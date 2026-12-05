package com.example.data.wifi

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import com.example.vpn.HubVpnService
import java.io.BufferedInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

internal data class ProxyTarget(
  val isConnect: Boolean,
  val method: String,
  val host: String,
  val port: Int,
  val targetPath: String,
  val version: String,
)

/**
 * Lightweight, real multi-client HTTP + HTTPS (CONNECT) proxy relay for built-in Wi-Fi Direct
 * hotspots. Binds outbound upstream sockets to Android's validated internet Network so guest
 * devices configuring Manual Proxy (e.g., 192.168.49.1:8080) get live internet and pass captive
 * portal checks without "?".
 */
class HotspotProxyServer(appContext: Context) {
  private val cm =
    appContext.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

  private val running = AtomicBoolean(false)
  private var serverSocket: ServerSocket? = null
  private var acceptThread: Thread? = null
  private var clientPool: ExecutorService? = null

  @Volatile
  var listeningPort: Int = 0
    private set

  fun start(): Int {
    if (running.get() && listeningPort > 0) return listeningPort
    stop()

    var boundSocket: ServerSocket? = null
    for (candidatePort in DEFAULT_PORTS) {
      val sock =
        runCatching {
          ServerSocket().apply {
            reuseAddress = true
            bind(InetSocketAddress(candidatePort))
          }
        }.getOrNull()
      if (sock != null) {
        boundSocket = sock
        break
      }
    }
    if (boundSocket == null) return 0

    serverSocket = boundSocket
    listeningPort = boundSocket.localPort
    running.set(true)
    val pool = Executors.newCachedThreadPool()
    clientPool = pool

    acceptThread =
      Thread(
          {
            while (running.get() && !boundSocket.isClosed) {
              try {
                val client = boundSocket.accept()
                pool.execute { handleClient(client) }
              } catch (_: Exception) {
                if (!running.get()) break
              }
            }
          },
          "WiFiHubHotspotProxyAccept",
        )
        .apply {
          isDaemon = true
          start()
        }

    return listeningPort
  }

  fun stop() {
    running.set(false)
    listeningPort = 0
    runCatching { serverSocket?.close() }
    serverSocket = null
    runCatching { acceptThread?.interrupt() }
    acceptThread = null
    runCatching { clientPool?.shutdownNow() }
    clientPool = null
  }

  private fun handleClient(clientSocket: Socket) {
    clientSocket.use { client ->
      runCatching {
        client.tcpNoDelay = true
        client.soTimeout = 30_000
        val rawIn = BufferedInputStream(client.getInputStream(), 8192)
        val rawOut = client.getOutputStream()

        val headerBlock = readHeaderBlock(rawIn) ?: return
        val lines = headerBlock.split("\r\n")
        if (lines.isEmpty()) return

        val requestLine = lines.first().trim()
        val headerList = ArrayList<Pair<String, String>>(lines.size)
        val headerMap = LinkedHashMap<String, String>(lines.size)
        for (i in 1 until lines.size) {
          val line = lines[i]
          val idx = line.indexOf(':')
          if (idx <= 0) continue
          val name = line.substring(0, idx).trim()
          val value = line.substring(idx + 1).trim()
          headerList.add(name to value)
          headerMap[name.lowercase()] = value
        }

        val target = parseProxyRequestLine(requestLine, headerMap)
        if (target == null) {
          writeSimpleResponse(rawOut, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
          return
        }

        val candidates = resolveCandidateUpstreamNetworks()
        val hub = HubVpnService.activeInstance
        val chosenNet =
          hub?.selectNetworkForFlow(target.host.hashCode() xor client.port)
            ?: candidates.firstOrNull()
        val orderedCandidates =
          buildList {
            if (chosenNet != null) add(chosenNet)
            for (c in candidates) {
              if (c != chosenNet) add(c)
            }
          }

        var upstreamSocket: Socket? = null
        try {
          if (orderedCandidates.isEmpty()) {
            val directSock = Socket()
            directSock.tcpNoDelay = true
            directSock.soTimeout = 30_000
            val addr =
              resolveAddress(target.host, null)
                ?: run {
                  writeSimpleResponse(rawOut, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                  directSock.close()
                  return
                }
            directSock.connect(InetSocketAddress(addr, target.port), 10_000)
            upstreamSocket = directSock
          } else {
            var lastErr: Exception? = null
            for (net in orderedCandidates) {
              val sock = Socket()
              try {
                sock.tcpNoDelay = true
                sock.soTimeout = 30_000
                runCatching { net.bindSocket(sock) }
                val addr = resolveAddress(target.host, net) ?: continue
                sock.connect(InetSocketAddress(addr, target.port), 10_000)
                upstreamSocket = sock
                break
              } catch (e: Exception) {
                lastErr = e
                runCatching { sock.close() }
                if (net == chosenNet) hub?.reportConnectFailure(net)
              }
            }
            if (upstreamSocket == null) {
              writeSimpleResponse(rawOut, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
              if (lastErr != null) return
              return
            }
          }

          val upIn = upstreamSocket.getInputStream()
          val upOut = upstreamSocket.getOutputStream()

          if (target.isConnect) {
            writeSimpleResponse(rawOut, "HTTP/1.1 200 Connection Established\r\n\r\n")
            tunnelBidirectional(client, rawIn, rawOut, upstreamSocket, upIn, upOut)
          } else {
            val forwarded = buildUpstreamHttpRequest(target, headerList)
            upOut.write(forwarded)
            upOut.flush()
            tunnelBidirectional(client, rawIn, rawOut, upstreamSocket, upIn, upOut)
          }
        } finally {
          hub?.releaseFlowNetwork(chosenNet)
          runCatching { upstreamSocket?.close() }
        }
      }
    }
  }

  private fun resolveCandidateUpstreamNetworks(): List<Network> {
    val hubNets = HubVpnService.activeInstance?.getAllUnderlyingNetworks().orEmpty()
    if (hubNets.isNotEmpty()) return hubNets
    val sysNets = WifiEventsFlow.findAllLiveWifiNetworks(cm).map { it.first }
    if (sysNets.isNotEmpty()) return sysNets
    return listOfNotNull(WifiEventsFlow.findBestUnderlyingInternetNetwork(cm))
  }

  private fun resolveAddress(host: String, upstreamNet: Network?): InetAddress? {
    if (upstreamNet != null) {
      val resolved = runCatching { upstreamNet.getAllByName(host).firstOrNull() }.getOrNull()
      if (resolved != null) return resolved
    }
    return runCatching { InetAddress.getByName(host) }.getOrNull()
  }

  private fun tunnelBidirectional(
    clientSocket: Socket,
    clientIn: InputStream,
    clientOut: OutputStream,
    upstreamSocket: Socket,
    upstreamIn: InputStream,
    upstreamOut: OutputStream,
  ) {
    clientSocket.soTimeout = 120_000
    upstreamSocket.soTimeout = 120_000

    val upstreamToClient =
      Thread {
        pipe(upstreamIn, clientOut)
        runCatching { clientSocket.shutdownOutput() }
      }.apply {
        isDaemon = true
        start()
      }

    pipe(clientIn, upstreamOut)
    runCatching { upstreamSocket.shutdownOutput() }
    runCatching { upstreamToClient.join(2_000L) }
  }

  private fun pipe(input: InputStream, output: OutputStream) {
    val buffer = ByteArray(16_384)
    try {
      while (running.get()) {
        val read = input.read(buffer)
        if (read < 0) break
        if (read == 0) continue
        output.write(buffer, 0, read)
        output.flush()
      }
    } catch (_: Exception) {
    }
  }

  private fun readHeaderBlock(input: BufferedInputStream): String? {
    val out = ByteArray(16_384)
    var count = 0
    var state = 0
    while (count < out.size) {
      val b = input.read()
      if (b < 0) break
      out[count++] = b.toByte()
      state =
        when (state) {
          0 -> if (b == '\r'.code) 1 else 0
          1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
          2 -> if (b == '\r'.code) 3 else 0
          3 -> if (b == '\n'.code) 4 else if (b == '\r'.code) 1 else 0
          else -> 0
        }
      if (state == 4) {
        return String(out, 0, count - 4, Charsets.US_ASCII)
      }
    }
    return null
  }

  private fun buildUpstreamHttpRequest(
    target: ProxyTarget,
    headers: List<Pair<String, String>>,
  ): ByteArray {
    val sb = StringBuilder(512)
    sb.append(target.method).append(' ').append(target.targetPath).append(' ').append(target.version).append("\r\n")
    var hasHost = false
    for ((name, value) in headers) {
      val lower = name.lowercase()
      if (lower == "proxy-connection" || lower == "connection") continue
      if (lower == "host") hasHost = true
      sb.append(name).append(": ").append(value).append("\r\n")
    }
    if (!hasHost) {
      val hostHeader = if (target.port == 80) target.host else "${target.host}:${target.port}"
      sb.append("Host: ").append(hostHeader).append("\r\n")
    }
    sb.append("Connection: close\r\n\r\n")
    return sb.toString().toByteArray(Charsets.US_ASCII)
  }

  private fun writeSimpleResponse(output: OutputStream, response: String) {
    runCatching {
      output.write(response.toByteArray(Charsets.US_ASCII))
      output.flush()
    }
  }

  companion object {
    private val DEFAULT_PORTS = listOf(8080, 8899, 8081, 8082, 8083, 8118)

    internal fun parseProxyRequestLine(
      requestLine: String,
      headers: Map<String, String>,
    ): ProxyTarget? {
      val parts = requestLine.trim().split(' ').filter { it.isNotEmpty() }
      if (parts.size < 3) return null
      val method = parts[0].uppercase()
      val rawTarget = parts[1]
      val version = parts[2]

      if (method == "CONNECT") {
        val (host, port) = parseHostPort(rawTarget, defaultPort = 443) ?: return null
        return ProxyTarget(
          isConnect = true,
          method = method,
          host = host,
          port = port,
          targetPath = rawTarget,
          version = version,
        )
      }

      if (rawTarget.startsWith("http://", ignoreCase = true) || rawTarget.startsWith("https://", ignoreCase = true)) {
        val uri = runCatching { URI(rawTarget) }.getOrNull() ?: return null
        val host = uri.host?.takeIf { it.isNotBlank() } ?: return null
        val defaultPort = if (uri.scheme.equals("https", ignoreCase = true)) 443 else 80
        val port = if (uri.port > 0) uri.port else defaultPort
        val pathPart = buildString {
          append(uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/")
          uri.rawQuery?.let { q -> append('?').append(q) }
        }
        return ProxyTarget(
          isConnect = false,
          method = method,
          host = host,
          port = port,
          targetPath = pathPart,
          version = version,
        )
      }

      val hostHeader = headers["host"] ?: return null
      val (host, port) = parseHostPort(hostHeader, defaultPort = 80) ?: return null
      val pathPart = if (rawTarget.startsWith("/")) rawTarget else "/$rawTarget"
      return ProxyTarget(
        isConnect = false,
        method = method,
        host = host,
        port = port,
        targetPath = pathPart,
        version = version,
      )
    }

    private fun parseHostPort(authority: String, defaultPort: Int): Pair<String, Int>? {
      val trimmed = authority.trim()
      if (trimmed.isEmpty()) return null
      return if (trimmed.startsWith("[")) {
        val endBracket = trimmed.indexOf(']')
        if (endBracket <= 1) return null
        val host = trimmed.substring(1, endBracket)
        val after = trimmed.substring(endBracket + 1)
        val port =
          if (after.startsWith(":")) {
            after.substring(1).toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
          } else {
            defaultPort
          }
        host to port
      } else {
        val colonIdx = trimmed.lastIndexOf(':')
        if (colonIdx > 0) {
          val host = trimmed.substring(0, colonIdx).trim()
          val port = trimmed.substring(colonIdx + 1).trim().toIntOrNull()
          if (host.isEmpty() || port == null || port !in 1..65535) return null
          host to port
        } else {
          trimmed to defaultPort
        }
      }
    }
  }
}
