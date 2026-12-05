package com.example.vpn

import android.net.VpnService
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class DnsFilter(
  private val blocklistRepository: BlocklistRepository,
  private val protectSocket: (DatagramSocket) -> Boolean,
) {
  data class DnsQuestion(
    val qname: String,
    val qtype: Int,
    val qclass: Int,
    val questionEndOffset: Int,
  )

  private data class CachedEntry(val responseBytes: ByteArray, val expiresAtMs: Long)

  private val cache = ConcurrentHashMap<String, CachedEntry>()
  private val resolvedIps = ConcurrentHashMap<String, InetAddress>()
  private val failureCounts = ConcurrentHashMap<String, AtomicInteger>()
  private val cooldownUntilMs = ConcurrentHashMap<String, Long>()
  private val queryExecutor =
    Executors.newCachedThreadPool { r ->
      Thread(r, "DnsFilterUpstream").apply { isDaemon = true }
    }

  @Volatile
  var adBlockingEnabled: Boolean = true
    set(value) {
      if (field != value) {
        field = value
        cache.clear()
      }
    }

  @Volatile var ipv6Enabled: Boolean = true
  @Volatile var upstreamDns: String = "1.1.1.1"
  @Volatile var dhcpDnsServers: List<String> = emptyList()

  fun isBlockedDomain(host: String): Boolean {
    val clean = host.trim().trimEnd('.').lowercase()
    if (clean.isEmpty()) return false
    // Never block OS network validation, captive portals, or core media playback hosts
    if (matchesSuffixSet(clean, PROTECTED_ALLOWLIST_DOMAINS)) return false
    if (matchesSuffixSet(clean, DOH_BYPASS_DOMAINS)) return true
    if (blocklistRepository.isBlocked(clean)) return true
    return matchesHighConfidenceAdSubdomain(clean)
  }

  private fun matchesHighConfidenceAdSubdomain(clean: String): Boolean {
    val firstDot = clean.indexOf('.')
    if (firstDot <= 0 || firstDot >= clean.length - 1) return false
    // Require at least 3 labels (subdomain.domain.tld) so root company domains are never misclassified
    val secondDot = clean.indexOf('.', firstDot + 1)
    if (secondDot == -1) return false
    val firstLabel = clean.substring(0, firstDot)
    if (firstLabel in AD_SUBDOMAIN_LABELS) return true
    if (firstLabel.startsWith("adservice") || firstLabel.startsWith("adserver")) return true
    if (firstLabel.startsWith("pagead") || firstLabel.startsWith("googleads")) return true
    return false
  }

  fun parseQuestion(dnsPayload: ByteArray, length: Int = dnsPayload.size): DnsQuestion? {
    if (length < 17) return null
    val qdCount = ((dnsPayload[4].toInt() and 0xFF) shl 8) or (dnsPayload[5].toInt() and 0xFF)
    if (qdCount < 1) return null

    val labels = StringBuilder()
    var pos = 12
    var jumps = 0
    var endOffset = -1

    while (pos < length && jumps < 16) {
      val len = dnsPayload[pos].toInt() and 0xFF
      if (len == 0) {
        if (endOffset == -1) endOffset = pos + 1
        break
      }
      if ((len and 0xC0) == 0xC0) {
        if (pos + 1 >= length) return null
        if (endOffset == -1) endOffset = pos + 2
        val ptr = ((len and 0x3F) shl 8) or (dnsPayload[pos + 1].toInt() and 0xFF)
        if (ptr >= length) return null
        pos = ptr
        jumps++
        continue
      }
      pos++
      if (pos + len > length) return null
      if (labels.isNotEmpty()) labels.append('.')
      labels.append(String(dnsPayload, pos, len, Charsets.US_ASCII))
      pos += len
    }

    val qEnd = if (endOffset != -1) endOffset else pos + 1
    if (qEnd + 4 > length) return null
    val qtype = ((dnsPayload[qEnd].toInt() and 0xFF) shl 8) or (dnsPayload[qEnd + 1].toInt() and 0xFF)
    val qclass =
      ((dnsPayload[qEnd + 2].toInt() and 0xFF) shl 8) or (dnsPayload[qEnd + 3].toInt() and 0xFF)
    return DnsQuestion(
      qname = labels.toString().lowercase(),
      qtype = qtype,
      qclass = qclass,
      questionEndOffset = qEnd + 4,
    )
  }

  fun buildBlockedResponse(query: ByteArray, question: DnsQuestion): ByteArray {
    val out = ByteArrayOutputStream(question.questionEndOffset + 32)
    out.write(query[0].toInt() and 0xFF)
    out.write(query[1].toInt() and 0xFF)
    val rd = query[2].toInt() and 0x01
    out.write(0x81 or rd)
    val isAOrAaaa = question.qtype == QTYPE_A || question.qtype == QTYPE_AAAA
    // Return 0.0.0.0 / :: for A/AAAA and NXDOMAIN for other record types (HTTPS/SVCB/TXT/CNAME)
    out.write(if (isAOrAaaa) 0x80 else 0x83)
    out.write(0)
    out.write(1)
    out.write(0)
    out.write(if (isAOrAaaa) 1 else 0)
    out.write(0)
    out.write(0)
    out.write(0)
    out.write(0)
    out.write(query, 12, question.questionEndOffset - 12)

    if (isAOrAaaa) {
      out.write(0xC0)
      out.write(0x0C)
      out.write((question.qtype ushr 8) and 0xFF)
      out.write(question.qtype and 0xFF)
      out.write(0)
      out.write(1)
      out.write(0)
      out.write(0)
      out.write(0)
      out.write(15)
      if (question.qtype == QTYPE_A) {
        out.write(0)
        out.write(4)
        out.write(0)
        out.write(0)
        out.write(0)
        out.write(0)
      } else {
        out.write(0)
        out.write(16)
        repeat(16) { out.write(0) }
      }
    }
    return out.toByteArray()
  }

  fun buildEmptyNoErrorResponse(query: ByteArray, question: DnsQuestion): ByteArray {
    val out = ByteArrayOutputStream(question.questionEndOffset)
    out.write(query[0].toInt() and 0xFF)
    out.write(query[1].toInt() and 0xFF)
    val rd = query[2].toInt() and 0x01
    out.write(0x81 or rd)
    out.write(0x80) // RA=1, RCODE=0 (NOERROR)
    out.write(0)
    out.write(1) // QDCOUNT=1
    out.write(0)
    out.write(0) // ANCOUNT=0
    out.write(0)
    out.write(0) // NSCOUNT=0
    out.write(0)
    out.write(0) // ARCOUNT=0
    out.write(query, 12, question.questionEndOffset - 12)
    return out.toByteArray()
  }

  private fun buildServFailResponse(query: ByteArray): ByteArray? {
    val question = parseQuestion(query) ?: return null
    val out = ByteArrayOutputStream(question.questionEndOffset)
    out.write(query[0].toInt() and 0xFF)
    out.write(query[1].toInt() and 0xFF)
    val rd = query[2].toInt() and 0x01
    out.write(0x81 or rd)
    out.write(0x82) // RA=1, RCODE=2 (SERVFAIL)
    out.write(0)
    out.write(1)
    out.write(0)
    out.write(0)
    out.write(0)
    out.write(0)
    out.write(0)
    out.write(0)
    out.write(query, 12, question.questionEndOffset - 12)
    return out.toByteArray()
  }

  fun handleDnsQuery(query: ByteArray): ByteArray? {
    val question = parseQuestion(query) ?: return forwardRawWithFallback(query, isProbe = false)

    if (adBlockingEnabled && isBlockedDomain(question.qname)) {
      return buildBlockedResponse(query, question)
    }

    // On IPv4-only Wi-Fi networks, answer AAAA immediately with empty NOERROR so OS/apps don't stall
    if (!ipv6Enabled && question.qtype == QTYPE_AAAA) {
      return buildEmptyNoErrorResponse(query, question)
    }

    val isProbe = matchesSuffixSet(question.qname, PROTECTED_ALLOWLIST_DOMAINS)
    val cacheKey =
      "${if (adBlockingEnabled) "adb" else "raw"}:${question.qname}:${question.qtype}:${question.qclass}"
    val now = System.currentTimeMillis()
    val cached = cache[cacheKey]
    if (cached != null && cached.expiresAtMs > now) {
      val copy = cached.responseBytes.copyOf()
      if (copy.size >= 2 && query.size >= 2) {
        copy[0] = query[0]
        copy[1] = query[1]
      }
      return copy
    }

    val response = forwardRawWithFallback(query, isProbe = isProbe) ?: return buildServFailResponse(query)
    if (response.size >= 12) {
      val rcode = response[3].toInt() and 0x0F
      if (rcode == 0 || rcode == 3) {
        if (cache.size > 2048) cache.clear()
        cache[cacheKey] = CachedEntry(response.copyOf(), now + 60_000L)
      }
    }
    return response
  }

  fun clearCache() {
    cache.clear()
    failureCounts.clear()
    cooldownUntilMs.clear()
  }

  private fun forwardRawWithFallback(query: ByteArray, isProbe: Boolean): ByteArray? {
    val rawCandidates =
      when {
        isProbe ->
          // Connectivity probes prioritize router DHCP DNS + configured fastest DNS for <20ms OS validation
          dhcpDnsServers + listOf(upstreamDns, "1.1.1.1", "8.8.8.8", ADGUARD_PRIMARY_DNS)
        adBlockingEnabled ->
          listOf(ADGUARD_PRIMARY_DNS, upstreamDns) +
            dhcpDnsServers +
            listOf(ADGUARD_SECONDARY_DNS, "1.1.1.1", "8.8.8.8")
        else ->
          listOf(upstreamDns) + dhcpDnsServers + listOf("1.1.1.1", "8.8.8.8")
      }
    val baseCandidates = rawCandidates.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
    if (baseCandidates.isEmpty()) return null

    val now = System.currentTimeMillis()
    val healthy = baseCandidates.filter { (cooldownUntilMs[it] ?: 0L) <= now }
    val candidates =
      if (healthy.isNotEmpty()) {
        healthy
      } else {
        cooldownUntilMs.clear()
        failureCounts.clear()
        baseCandidates
      }

    // Hedged fast race across top-2 healthy DNS servers: wait 220ms on primary before hedging secondary
    val primary = candidates[0]
    val secondary = candidates.getOrNull(1)
    if (secondary != null) {
      val raced = raceTwoDnsServers(query, primary, secondary)
      if (raced != null) return raced
    } else {
      val resp = sendSingleDnsQuery(query, primary, timeoutMs = 800)
      if (resp != null) {
        markSuccess(primary)
        return resp
      }
      markFailure(primary)
    }

    val startIdx = if (secondary != null) 2 else 1
    for (index in startIdx until candidates.size) {
      val server = candidates[index]
      val resp = sendSingleDnsQuery(query, server, timeoutMs = 700)
      if (resp != null) {
        markSuccess(server)
        return resp
      }
      markFailure(server)
    }
    return null
  }

  private fun raceTwoDnsServers(query: ByteArray, primary: String, secondary: String): ByteArray? {
    val completion = ExecutorCompletionService<Pair<String, ByteArray?>>(queryExecutor)
    val futures = ArrayList<Future<Pair<String, ByteArray?>>>(2)
    try {
      futures.add(
        completion.submit { primary to sendSingleDnsQuery(query, primary, timeoutMs = 850) }
      )
      val firstPolled = completion.poll(220L, TimeUnit.MILLISECONDS)
      if (firstPolled != null) {
        val (srv, data) = firstPolled.get()
        if (data != null) {
          markSuccess(srv)
          return data
        }
        markFailure(srv)
      }

      futures.add(
        completion.submit { secondary to sendSingleDnsQuery(query, secondary, timeoutMs = 800) }
      )
      val remaining = if (firstPolled != null) 1 else 2
      val deadline = System.currentTimeMillis() + 850L
      for (i in 0 until remaining) {
        val waitMs = (deadline - System.currentTimeMillis()).coerceAtLeast(1L)
        val finished = completion.poll(waitMs, TimeUnit.MILLISECONDS) ?: break
        val (srv, data) = finished.get()
        if (data != null) {
          markSuccess(srv)
          return data
        }
        markFailure(srv)
      }
      return null
    } catch (_: Exception) {
      return null
    } finally {
      futures.forEach { it.cancel(true) }
    }
  }

  private fun markSuccess(server: String) {
    failureCounts[server]?.set(0)
    cooldownUntilMs.remove(server)
  }

  private fun markFailure(server: String) {
    val fails = failureCounts.computeIfAbsent(server) { AtomicInteger(0) }.incrementAndGet()
    if (fails >= 2) {
      cooldownUntilMs[server] = System.currentTimeMillis() + 45_000L
    }
  }

  private fun sendSingleDnsQuery(query: ByteArray, serverIp: String, timeoutMs: Int): ByteArray? {
    var socket: DatagramSocket? = null
    return try {
      socket = DatagramSocket()
      if (!protectSocket(socket)) return null
      socket.soTimeout = timeoutMs
      val dnsAddr = resolvedIps.computeIfAbsent(serverIp) { InetAddress.getByName(it) }
      socket.send(DatagramPacket(query, query.size, dnsAddr, 53))
      val rxBuf = ByteArray(2048)
      val rxPacket = DatagramPacket(rxBuf, rxBuf.size)
      socket.receive(rxPacket)
      rxBuf.copyOf(rxPacket.length)
    } catch (_: Exception) {
      null
    } finally {
      try {
        socket?.close()
      } catch (_: Exception) {
      }
    }
  }

  private fun matchesSuffixSet(host: String, set: Set<String>): Boolean {
    if (host in set) return true
    var dotIdx = host.indexOf('.')
    while (dotIdx != -1 && dotIdx + 1 < host.length) {
      val parent = host.substring(dotIdx + 1)
      if (parent in set) return true
      dotIdx = host.indexOf('.', dotIdx + 1)
    }
    return false
  }

  companion object {
    private const val QTYPE_A = 1
    private const val QTYPE_AAAA = 28
    private const val ADGUARD_PRIMARY_DNS = "94.140.14.14"
    private const val ADGUARD_SECONDARY_DNS = "94.140.15.15"

    private val AD_SUBDOMAIN_LABELS =
      setOf(
        "ads",
        "ads1",
        "ads2",
        "ads3",
        "adservice",
        "adservices",
        "adserver",
        "adclick",
        "adclicks",
        "adtrack",
        "adtracker",
        "adtracking",
        "adsystem",
        "addelivery",
        "adnetwork",
        "bannerads",
        "popads",
        "adx",
        "admob",
      )

    private val PROTECTED_ALLOWLIST_DOMAINS =
      setOf(
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "clients1.google.com",
        "clients2.google.com",
        "clients3.google.com",
        "clients4.google.com",
        "www.gstatic.com",
        "www.google.com",
        "connect.rom.miui.com",
        "captive.apple.com",
        "www.apple.com",
        "msftconnecttest.com",
        "www.msftconnecttest.com",
        "msftncsi.com",
        "www.msftncsi.com",
        "detectportal.firefox.com",
        "cp.cloudflare.com",
        "connectivitycheck.platform.hicloud.com",
        "connectivitycheck.cbg-app.huawei.com",
        "googlevideo.com",
        "youtubei.googleapis.com",
        "ytimg.com",
      )

    private val DOH_BYPASS_DOMAINS =
      setOf(
        "dns.google",
        "dns.google.com",
        "dns64.dns.google",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "chrome.cloudflare-dns.com",
        "one.one.one.one",
        "security.cloudflare-dns.com",
        "family.cloudflare-dns.com",
        "dns.quad9.net",
        "dns9.quad9.net",
        "dns10.quad9.net",
        "dns11.quad9.net",
        "doh.opendns.com",
        "doh.familyshield.opendns.com",
        "dns.nextdns.io",
        "doh.cleanbrowsing.org",
        "doh.dns.sb",
        "dns.sb",
        "dns.switch.ch",
        "doh.applied-privacy.net",
        "dns.alidns.com",
        "doh.pub",
        "dns.twnic.tw",
        "doh.libredns.gr",
        "odoh.cloudflare-dns.com",
        "dns.adguard.com",
        "dns.adguard-dns.com",
        "freedns.controld.com",
        "dns.mullvad.net",
        "mask.icloud.com",
        "mask-h2.icloud.com",
      )

    fun forVpn(vpnService: VpnService, blocklistRepository: BlocklistRepository): DnsFilter =
      DnsFilter(blocklistRepository) { sock -> vpnService.protect(sock) }
  }
}
