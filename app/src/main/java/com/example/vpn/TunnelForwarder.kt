package com.example.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import com.example.data.wifi.WifiEventsFlow
import java.io.ByteArrayOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select

class TunnelForwarder(
  private val vpnService: VpnService,
  private val dnsFilter: DnsFilter,
  private val trafficBalancer: TrafficBalancer,
) {
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private val running = AtomicBoolean(false)

  private val selector: Selector = Selector.open()
  private val priorityToTun = Channel<ByteArray>(capacity = 4096)
  private val outboundToTun = Channel<ByteArray>(capacity = 4096)
  private val pendingActions = ConcurrentLinkedQueue<() -> Unit>()

  private val tcpSessions = ConcurrentHashMap<FlowKey, TcpSession>()
  private val udpSessions = ConcurrentHashMap<FlowKey, UdpSession>()

  @Volatile private var tunInput: FileInputStream? = null
  @Volatile private var tunOutput: FileOutputStream? = null

  private var readerJob: Job? = null
  private var writerJob: Job? = null
  private var selectorJob: Job? = null
  private var cleanerJob: Job? = null

  private class IpKey(val bytes: ByteArray) {
    private val hash = bytes.contentHashCode()

    override fun equals(other: Any?): Boolean = other is IpKey && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = hash
  }

  private data class FlowKey(
    val isIpv6: Boolean,
    val protocol: Int,
    val srcPort: Int,
    val dstIp: IpKey,
    val dstPort: Int,
  )

  private enum class TcpState {
    CONNECTING,
    ESTABLISHED,
    CLIENT_FIN_WAIT,
    SERVER_FIN_WAIT,
    CLOSED,
  }

  private class TcpSession(
    val key: FlowKey,
    val isIpv6: Boolean,
    val clientIp: ByteArray,
    val serverIp: ByteArray,
    val clientPort: Int,
    val serverPort: Int,
    val channel: SocketChannel?,
    val isLocalDnsTcp: Boolean = false,
    @Volatile var state: TcpState,
    @Volatile var mySeq: Long,
    @Volatile var theirSeq: Long,
    @Volatile var ackedByClientSeq: Long,
    @Volatile var clientWindow: Int,
    var initialInspectionDone: Boolean = false,
    val inspectionBuffer: ByteArrayOutputStream = ByteArrayOutputStream(2048),
    val dnsTcpBuffer: ByteArrayOutputStream = ByteArrayOutputStream(512),
    var clientFinReceived: Boolean = false,
    var clientShutdownDone: Boolean = false,
    var serverFinSent: Boolean = false,
    var serverFinAtMs: Long = 0L,
    val pendingOutbound: ConcurrentLinkedQueue<ByteBuffer> = ConcurrentLinkedQueue(),
    @Volatile var lastActivityMs: Long = System.currentTimeMillis(),
    val boundNetwork: Network? = null,
    @Volatile var networkReleased: Boolean = false,
  )

  private class UdpSession(
    val key: FlowKey,
    val isIpv6: Boolean,
    val clientIp: ByteArray,
    val serverIp: ByteArray,
    val clientPort: Int,
    val serverPort: Int,
    val channel: DatagramChannel,
    @Volatile var lastActivityMs: Long = System.currentTimeMillis(),
    val boundNetwork: Network? = null,
    @Volatile var networkReleased: Boolean = false,
  )

  fun start(tunFd: java.io.FileDescriptor) {
    if (!running.compareAndSet(false, true)) return

    val tunIn = FileInputStream(tunFd)
    val tunOut = FileOutputStream(tunFd)
    tunInput = tunIn
    tunOutput = tunOut

    writerJob =
      scope.launch {
        try {
          while (isActive && running.get()) {
            // Drain all priority control/DNS packets before bulk data packets (eliminates bufferbloat)
            while (true) {
              val prio = priorityToTun.tryReceive().getOrNull() ?: break
              tunOut.write(prio)
            }
            val packet =
              select<ByteArray?> {
                priorityToTun.onReceiveCatching { it.getOrNull() }
                outboundToTun.onReceiveCatching { it.getOrNull() }
              } ?: break
            tunOut.write(packet)
          }
        } catch (_: Exception) {
        }
      }

    selectorJob = scope.launch { runSelectorLoop() }

    cleanerJob =
      scope.launch {
        while (isActive && running.get()) {
          delay(10_000L)
          cleanupIdleSessions()
          trafficBalancer.pruneIdleFlows()
        }
      }

    readerJob =
      scope.launch {
        val buf = ByteArray(32767)
        while (isActive && running.get()) {
          val len =
            try {
              tunIn.read(buf)
            } catch (_: Exception) {
              -1
            }
          if (len < 0) break
          if (len == 0) continue
          val copy = buf.copyOf(len)
          handleIncomingTunPacket(copy, len)
        }
      }
  }

  fun resetSessions() {
    pendingActions.add {
      tcpSessions.values.forEach { closeTcpSession(it, sendRst = true) }
      tcpSessions.clear()
      udpSessions.values.forEach { session ->
        releaseSessionNetwork(session)
        try {
          session.channel.close()
        } catch (_: Exception) {
        }
      }
      udpSessions.clear()
      trafficBalancer.reset()
      dnsFilter.clearCache()
    }
    try {
      selector.wakeup()
    } catch (_: Exception) {
    }
  }

  fun stop() {
    if (!running.compareAndSet(true, false)) return
    readerJob?.cancel()
    writerJob?.cancel()
    selectorJob?.cancel()
    cleanerJob?.cancel()
    try {
      tunInput?.close()
    } catch (_: Exception) {
    }
    try {
      tunOutput?.close()
    } catch (_: Exception) {
    }
    tunInput = null
    tunOutput = null

    tcpSessions.values.forEach {
      try {
        it.channel?.close()
      } catch (_: Exception) {
      }
    }
    tcpSessions.clear()
    udpSessions.values.forEach { session ->
      releaseSessionNetwork(session)
      try {
        session.channel.close()
      } catch (_: Exception) {
      }
    }
    udpSessions.clear()
    try {
      selector.close()
    } catch (_: Exception) {
    }
    priorityToTun.close()
    outboundToTun.close()
    scope.cancel()
  }

  private fun handleIncomingTunPacket(packet: ByteArray, length: Int) {
    if (length < 1) return
    val version = (packet[0].toInt() ushr 4) and 0x0F
    if (version == 6) {
      handleIncomingIpv6Packet(packet, length)
      return
    }

    val ip = IpPacket.parseIpv4(packet, length) ?: return
    val dstIpInt = IpPacket.ipBytesToInt(ip.dstIp)

    when (ip.protocol) {
      IpPacket.PROTOCOL_UDP -> {
        val udp = IpPacket.parseUdp(packet, ip) ?: return
        if (udp.dstPort == 53) {
          val query = packet.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)
          scope.launch {
            val response = dnsFilter.handleDnsQuery(query)
            if (response != null) {
              val replyPkt =
                IpPacket.buildUdpPacket(
                  srcIp = ip.dstIp,
                  srcPort = udp.dstPort,
                  dstIp = ip.srcIp,
                  dstPort = udp.srcPort,
                  payload = response,
                )
              enqueuePriorityToTun(replyPkt)
            }
          }
          return
        }
        if (shouldBlockIpv4Connection(dstIpInt, udp.dstPort)) {
          return
        }
        if (
          dnsFilter.adBlockingEnabled &&
            (udp.dstPort == 443 || udp.dstPort == 8443) &&
            isQuicPacket(packet, udp.payloadOffset, udp.payloadLength)
        ) {
          // Force HTTP/3 & QUIC ad/tracker connections to fall back to TCP TLS SNI filtering
          return
        }
        handleUdpPayload(
          isIpv6 = false,
          srcIp = ip.srcIp,
          dstIp = ip.dstIp,
          udp = udp,
          packet = packet,
        )
      }
      IpPacket.PROTOCOL_TCP -> {
        val tcp = IpPacket.parseTcp(packet, ip) ?: return
        if (shouldBlockIpv4Connection(dstIpInt, tcp.dstPort)) {
          sendImmediateRstForPacket(isIpv6 = false, srcIp = ip.srcIp, dstIp = ip.dstIp, tcp = tcp)
          return
        }
        handleTcpPacket(
          isIpv6 = false,
          srcIp = ip.srcIp,
          dstIp = ip.dstIp,
          tcp = tcp,
          packet = packet,
        )
      }
    }
  }

  private fun handleIncomingIpv6Packet(packet: ByteArray, length: Int) {
    val ip6 = IpPacket.parseIpv6(packet, length) ?: return
    when (ip6.nextHeader) {
      IpPacket.PROTOCOL_UDP -> {
        val udp = IpPacket.parseIpv6Udp(packet, ip6) ?: return
        if (udp.dstPort == 53) {
          val query = packet.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)
          scope.launch {
            val response = dnsFilter.handleDnsQuery(query)
            if (response != null) {
              val reply =
                IpPacket.buildIpv6UdpPacket(
                  srcIp = ip6.dstIp,
                  srcPort = udp.dstPort,
                  dstIp = ip6.srcIp,
                  dstPort = udp.srcPort,
                  payload = response,
                )
              enqueuePriorityToTun(reply)
            }
          }
          return
        }
        if (shouldBlockIpv6Connection(ip6.dstIp, udp.dstPort)) {
          return
        }
        if (
          dnsFilter.adBlockingEnabled &&
            (udp.dstPort == 443 || udp.dstPort == 8443) &&
            isQuicPacket(packet, udp.payloadOffset, udp.payloadLength)
        ) {
          return
        }
        handleUdpPayload(
          isIpv6 = true,
          srcIp = ip6.srcIp,
          dstIp = ip6.dstIp,
          udp = udp,
          packet = packet,
        )
      }
      IpPacket.PROTOCOL_TCP -> {
        val tcp = IpPacket.parseIpv6Tcp(packet, ip6) ?: return
        if (shouldBlockIpv6Connection(ip6.dstIp, tcp.dstPort)) {
          sendImmediateRstForPacket(
            isIpv6 = true,
            srcIp = ip6.srcIp,
            dstIp = ip6.dstIp,
            tcp = tcp,
          )
          return
        }
        handleTcpPacket(
          isIpv6 = true,
          srcIp = ip6.srcIp,
          dstIp = ip6.dstIp,
          tcp = tcp,
          packet = packet,
        )
      }
    }
  }

  private fun sendImmediateRstForPacket(
    isIpv6: Boolean,
    srcIp: ByteArray,
    dstIp: ByteArray,
    tcp: IpPacket.ParsedTcp,
  ) {
    if ((tcp.flags and IpPacket.TCP_RST) != 0) return
    val nextAck =
      if ((tcp.flags and IpPacket.TCP_SYN) != 0) {
        (tcp.seqNum + 1) and 0xFFFFFFFFL
      } else {
        (tcp.seqNum + tcp.payloadLength.toLong()) and 0xFFFFFFFFL
      }
    sendTcpRst(isIpv6, dstIp, tcp.dstPort, srcIp, tcp.srcPort, tcp.ackNum, nextAck)
  }

  private fun shouldBlockIpv4Connection(dstIpInt: Int, dstPort: Int): Boolean {
    if (dstIpInt == 0 || dstIpInt == LOOPBACK_IPV4_INT) return true
    if (!dnsFilter.adBlockingEnabled) return false
    if (dstPort == 853) return true
    if (dstPort == 443 && dstIpInt in DOH_SERVER_IPV4_INTS) return true
    return false
  }

  private fun shouldBlockIpv6Connection(dstIp: ByteArray, dstPort: Int): Boolean {
    if (IpPacket.isUnspecifiedOrLoopbackIpv6(dstIp)) return true
    if (!dnsFilter.adBlockingEnabled) return false
    if (dstPort == 853) return true
    if (dstPort == 443 && IpKey(dstIp) in DOH_SERVER_IPV6_KEYS) return true
    return false
  }

  private fun handleUdpPayload(
    isIpv6: Boolean,
    srcIp: ByteArray,
    dstIp: ByteArray,
    udp: IpPacket.ParsedUdp,
    packet: ByteArray,
  ) {
    val key = FlowKey(isIpv6, IpPacket.PROTOCOL_UDP, udp.srcPort, IpKey(dstIp), udp.dstPort)
    val payload = packet.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)

    pendingActions.add {
      val existing = udpSessions[key]
      val session =
        if (existing != null && existing.channel.isOpen) {
          existing
        } else {
          val hub = vpnService as? HubVpnService
          var chosenNet: Network? = null
          try {
            val ch = DatagramChannel.open()
            ch.configureBlocking(false)
            ch.socket().receiveBufferSize = 262144
            ch.socket().sendBufferSize = 262144
            if (!vpnService.protect(ch.socket())) {
              ch.close()
              return@add
            }
            chosenNet = selectBalancedWifiNetwork(key.hashCode())
            if (chosenNet != null) {
              try {
                chosenNet.bindSocket(ch.socket())
              } catch (_: Exception) {
              }
            }
            val remoteAddr = InetSocketAddress(IpPacket.ipBytesToInetAddress(dstIp), udp.dstPort)
            try {
              ch.connect(remoteAddr)
            } catch (connectErr: Exception) {
              hub?.reportConnectFailure(chosenNet)
              releaseAcquiredNetwork(chosenNet)
              val fallbackNet =
                hub?.getAllUnderlyingNetworks()?.firstOrNull { it != chosenNet }
              if (fallbackNet != null) {
                chosenNet = fallbackNet
                hub.selectNetworkForFlow(key.hashCode())
                try {
                  fallbackNet.bindSocket(ch.socket())
                } catch (_: Exception) {
                }
                ch.connect(remoteAddr)
              } else {
                ch.close()
                throw connectErr
              }
            }
            val newSession =
              UdpSession(
                key = key,
                isIpv6 = isIpv6,
                clientIp = srcIp,
                serverIp = dstIp,
                clientPort = udp.srcPort,
                serverPort = udp.dstPort,
                channel = ch,
                boundNetwork = chosenNet,
              )
            ch.register(selector, SelectionKey.OP_READ, newSession)
            udpSessions[key] = newSession
            newSession
          } catch (_: Exception) {
            releaseAcquiredNetwork(chosenNet)
            return@add
          }
        }
      session.lastActivityMs = System.currentTimeMillis()
      try {
        session.channel.write(ByteBuffer.wrap(payload))
      } catch (_: Exception) {
        udpSessions.remove(key)
        releaseSessionNetwork(session)
        try {
          session.channel.close()
        } catch (_: Exception) {
        }
      }
    }
    try {
      selector.wakeup()
    } catch (_: Exception) {
    }
  }

  private fun handleTcpPacket(
    isIpv6: Boolean,
    srcIp: ByteArray,
    dstIp: ByteArray,
    tcp: IpPacket.ParsedTcp,
    packet: ByteArray,
  ) {
    val key = FlowKey(isIpv6, IpPacket.PROTOCOL_TCP, tcp.srcPort, IpKey(dstIp), tcp.dstPort)
    val isSyn = (tcp.flags and IpPacket.TCP_SYN) != 0
    val isAck = (tcp.flags and IpPacket.TCP_ACK) != 0
    val isFin = (tcp.flags and IpPacket.TCP_FIN) != 0
    val isRst = (tcp.flags and IpPacket.TCP_RST) != 0
    val payload =
      if (tcp.payloadLength > 0) {
        packet.copyOfRange(tcp.payloadOffset, tcp.payloadOffset + tcp.payloadLength)
      } else {
        null
      }

    pendingActions.add {
      val session = tcpSessions[key]
      if (isRst) {
        if (session != null) {
          closeTcpSession(session, sendRst = false)
          tcpSessions.remove(key)
        }
        return@add
      }

      if (isSyn && !isAck) {
        val expectedTheirSeq = (tcp.seqNum + 1) and 0xFFFFFFFFL
        if (
          session != null &&
            session.state == TcpState.CONNECTING &&
            session.theirSeq == expectedTheirSeq
        ) {
          return@add
        }
        if (session != null) {
          closeTcpSession(session, sendRst = false)
          tcpSessions.remove(key)
        }
        val initialSeq = (System.nanoTime() and 0x7FFFFFFFL)
        if (tcp.dstPort == 53) {
          // Intercept DNS-over-TCP locally via DnsFilter so ad/tracker fallback to TCP/53 cannot bypass filtering
          val dnsSession =
            TcpSession(
              key = key,
              isIpv6 = isIpv6,
              clientIp = srcIp,
              serverIp = dstIp,
              clientPort = tcp.srcPort,
              serverPort = tcp.dstPort,
              channel = null,
              isLocalDnsTcp = true,
              state = TcpState.CONNECTING,
              mySeq = initialSeq,
              theirSeq = expectedTheirSeq,
              ackedByClientSeq = initialSeq,
              clientWindow = tcp.window.coerceAtLeast(16384),
            )
          tcpSessions[key] = dnsSession
          onTcpConnected(dnsSession)
          return@add
        }
        val hub = vpnService as? HubVpnService
        var chosenNet: Network? = null
        var ch: SocketChannel? = null
        try {
          val opened = SocketChannel.open()
          ch = opened
          opened.configureBlocking(false)
          opened.socket().tcpNoDelay = true
          opened.socket().keepAlive = true
          opened.socket().receiveBufferSize = 262144
          opened.socket().sendBufferSize = 262144
          if (!vpnService.protect(opened.socket())) {
            opened.close()
            sendTcpRst(isIpv6, dstIp, tcp.dstPort, srcIp, tcp.srcPort, 0L, expectedTheirSeq)
            return@add
          }
          chosenNet = selectBalancedWifiNetwork(key.hashCode())
          if (chosenNet != null) {
            try {
              chosenNet.bindSocket(opened.socket())
            } catch (_: Exception) {
            }
          }
          val remote = InetSocketAddress(IpPacket.ipBytesToInetAddress(dstIp), tcp.dstPort)
          var connectedImmediately = false
          try {
            connectedImmediately = opened.connect(remote)
          } catch (connectErr: Exception) {
            hub?.reportConnectFailure(chosenNet)
            releaseAcquiredNetwork(chosenNet)
            val fallbackNet = hub?.getAllUnderlyingNetworks()?.firstOrNull { it != chosenNet }
            if (fallbackNet != null) {
              chosenNet = fallbackNet
              trafficBalancer.acquireFlowNetwork(fallbackNet)
              try {
                fallbackNet.bindSocket(opened.socket())
              } catch (_: Exception) {
              }
              connectedImmediately = opened.connect(remote)
            } else {
              throw connectErr
            }
          }
          val newSession =
            TcpSession(
              key = key,
              isIpv6 = isIpv6,
              clientIp = srcIp,
              serverIp = dstIp,
              clientPort = tcp.srcPort,
              serverPort = tcp.dstPort,
              channel = opened,
              state = TcpState.CONNECTING,
              mySeq = initialSeq,
              theirSeq = expectedTheirSeq,
              ackedByClientSeq = initialSeq,
              clientWindow = tcp.window.coerceAtLeast(16384),
              boundNetwork = chosenNet,
            )
          tcpSessions[key] = newSession
          if (connectedImmediately) {
            onTcpConnected(newSession)
            opened.register(selector, SelectionKey.OP_READ, newSession)
          } else {
            opened.register(selector, SelectionKey.OP_CONNECT, newSession)
          }
        } catch (_: Exception) {
          releaseAcquiredNetwork(chosenNet)
          try {
            ch?.close()
          } catch (_: Exception) {
          }
          sendTcpRst(isIpv6, dstIp, tcp.dstPort, srcIp, tcp.srcPort, 0L, expectedTheirSeq)
        }
        return@add
      }

      if (session == null || session.state == TcpState.CLOSED) {
        if (isFin) {
          val finAckTarget = (tcp.seqNum + (payload?.size ?: 0) + 1L) and 0xFFFFFFFFL
          sendTcpAckPacket(
            isIpv6,
            dstIp,
            tcp.dstPort,
            srcIp,
            tcp.srcPort,
            tcp.ackNum,
            finAckTarget,
          )
        } else if (!isRst) {
          val ackTarget =
            if (tcp.payloadLength > 0) (tcp.seqNum + tcp.payloadLength) and 0xFFFFFFFFL
            else (tcp.seqNum + 1) and 0xFFFFFFFFL
          sendTcpRst(isIpv6, dstIp, tcp.dstPort, srcIp, tcp.srcPort, tcp.ackNum, ackTarget)
        }
        return@add
      }

      session.lastActivityMs = System.currentTimeMillis()
      session.clientWindow = tcp.window.coerceAtLeast(16384)
      if (isAck && signedSeqDiff(tcp.ackNum, session.ackedByClientSeq) > 0L) {
        session.ackedByClientSeq = tcp.ackNum
        // Re-enable OP_READ if flow control had paused server reads
        val ch = session.channel
        val selKey = ch?.keyFor(selector)
        if (
          selKey != null &&
            selKey.isValid &&
            (session.state == TcpState.ESTABLISHED || session.state == TcpState.CLIENT_FIN_WAIT) &&
            (selKey.interestOps() and SelectionKey.OP_READ) == 0
        ) {
          selKey.interestOps(selKey.interestOps() or SelectionKey.OP_READ)
        }
      }

      // If server already sent FIN and client only sent final ACK/FIN
      if (session.state == TcpState.SERVER_FIN_WAIT) {
        if (isFin && !session.clientFinReceived) {
          session.clientFinReceived = true
          session.theirSeq = (tcp.seqNum + (payload?.size ?: 0) + 1L) and 0xFFFFFFFFL
          sendTcpAck(session)
          tcpSessions.remove(key)
          closeTcpSession(session, sendRst = false)
        }
        return@add
      }

      if (
        payload != null &&
          payload.isNotEmpty() &&
          (session.state == TcpState.ESTABLISHED || session.state == TcpState.CLIENT_FIN_WAIT) &&
          !session.clientFinReceived
      ) {
        val diff = signedSeqDiff(tcp.seqNum, session.theirSeq)
        val slice: ByteArray? =
          when {
            diff == 0L -> payload
            diff < 0L -> {
              val overlap = (-diff)
              if (overlap < payload.size.toLong()) {
                payload.copyOfRange(overlap.toInt(), payload.size)
              } else {
                null
              }
            }
            else -> null
          }

        if (slice != null && slice.isNotEmpty()) {
          session.theirSeq = (session.theirSeq + slice.size.toLong()) and 0xFFFFFFFFL

          if (session.isLocalDnsTcp) {
            handleLocalDnsTcpPayload(session, slice)
          } else if (!processOutboundPayloadWithInspection(session, slice)) {
            tcpSessions.remove(key)
            return@add
          }
        }

        // Acknowledge up to current theirSeq (also sends duplicate ACK on out-of-order)
        sendTcpAck(session)
      }

      if (isFin && !session.clientFinReceived) {
        val expectedFinSeq = session.theirSeq
        if (signedSeqDiff(tcp.seqNum + (payload?.size ?: 0), expectedFinSeq) == 0L) {
          session.clientFinReceived = true
          session.theirSeq = (session.theirSeq + 1) and 0xFFFFFFFFL
          session.state = TcpState.CLIENT_FIN_WAIT
          sendTcpAck(session)
          if (session.isLocalDnsTcp) {
            if (!session.serverFinSent) {
              session.serverFinSent = true
              val finPkt =
                buildSessionTcpPacket(
                  session = session,
                  flags = IpPacket.TCP_FIN or IpPacket.TCP_ACK,
                )
              session.mySeq = (session.mySeq + 1) and 0xFFFFFFFFL
              enqueuePriorityToTun(finPkt)
            }
            tcpSessions.remove(key)
            closeTcpSession(session, sendRst = false)
            return@add
          }
          // Flush buffered inspection bytes before shutting down output if client closed after sending ClientHello/HTTP
          flushPendingInspectionBuffer(session)
          val ch = session.channel
          if (session.pendingOutbound.isEmpty() && !session.clientShutdownDone && ch != null) {
            session.clientShutdownDone = true
            try {
              ch.shutdownOutput()
            } catch (_: Exception) {
            }
          } else {
            val selKey = ch?.keyFor(selector)
            if (selKey != null && selKey.isValid) {
              selKey.interestOps(selKey.interestOps() or SelectionKey.OP_WRITE)
            }
          }
        }
      }
    }
    try {
      selector.wakeup()
    } catch (_: Exception) {
    }
  }

  private fun processOutboundPayloadWithInspection(session: TcpSession, slice: ByteArray): Boolean {
    if (!session.initialInspectionDone) {
      if (!dnsFilter.adBlockingEnabled) {
        session.initialInspectionDone = true
        enqueueOutboundSlice(session, slice)
        return true
      }

      session.inspectionBuffer.write(slice, 0, slice.size)
      val buffered = session.inspectionBuffer.toByteArray()
      when (val verdict = inspectPayloadForBlocking(buffered)) {
        is InspectionVerdict.NeedMoreData -> {
          if (buffered.size < MAX_TLS_INSPECT_BYTES) {
            // Keep buffering ClientHello segments until SNI is readable (handles PQ KeyShare > 1460B)
            return true
          }
          session.initialInspectionDone = true
          session.inspectionBuffer.reset()
          enqueueOutboundSlice(session, buffered)
          return true
        }
        is InspectionVerdict.Block -> {
          session.initialInspectionDone = true
          session.inspectionBuffer.reset()
          closeTcpSession(session, sendRst = true)
          return false
        }
        is InspectionVerdict.Allow -> {
          session.initialInspectionDone = true
          session.inspectionBuffer.reset()
          enqueueOutboundSlice(session, buffered)
          return true
        }
      }
    } else {
      enqueueOutboundSlice(session, slice)
      return true
    }
  }

  private fun flushPendingInspectionBuffer(session: TcpSession) {
    if (!session.initialInspectionDone && session.inspectionBuffer.size() > 0) {
      val buffered = session.inspectionBuffer.toByteArray()
      session.inspectionBuffer.reset()
      session.initialInspectionDone = true
      enqueueOutboundSlice(session, buffered)
    }
  }

  private fun enqueueOutboundSlice(session: TcpSession, bytes: ByteArray) {
    if (bytes.isEmpty()) return
    session.pendingOutbound.add(ByteBuffer.wrap(bytes))
    val ch = session.channel ?: return
    val selKey = ch.keyFor(selector)
    if (selKey != null && selKey.isValid) {
      selKey.interestOps(selKey.interestOps() or SelectionKey.OP_WRITE)
    }
  }

  private fun inspectPayloadForBlocking(buffered: ByteArray): InspectionVerdict {
    if (buffered.size >= 5 && (buffered[0].toInt() and 0xFF) == 0x16) {
      val sni = extractTlsSni(buffered)
      if (sni != null) {
        return if (dnsFilter.isBlockedDomain(sni)) {
          InspectionVerdict.Block
        } else {
          InspectionVerdict.Allow
        }
      }
      val recordLen = ((buffered[3].toInt() and 0xFF) shl 8) or (buffered[4].toInt() and 0xFF)
      val fullRecordLen = (5 + recordLen).coerceAtMost(MAX_TLS_INSPECT_BYTES)
      return if (buffered.size < fullRecordLen) {
        InspectionVerdict.NeedMoreData
      } else {
        InspectionVerdict.Allow
      }
    }

    if (looksLikeHttpRequest(buffered)) {
      if (looksLikeDohHttpPath(buffered)) {
        return InspectionVerdict.Block
      }
      val host = extractHttpHost(buffered)
      if (host != null) {
        return if (dnsFilter.isBlockedDomain(host)) {
          InspectionVerdict.Block
        } else {
          InspectionVerdict.Allow
        }
      }
      val ascii = String(buffered, 0, buffered.size.coerceAtMost(MAX_TLS_INSPECT_BYTES), Charsets.US_ASCII)
      return if (!ascii.contains("\r\n\r\n") && buffered.size < MAX_TLS_INSPECT_BYTES) {
        InspectionVerdict.NeedMoreData
      } else {
        InspectionVerdict.Allow
      }
    }

    return InspectionVerdict.Allow
  }

  private fun handleLocalDnsTcpPayload(session: TcpSession, slice: ByteArray) {
    session.dnsTcpBuffer.write(slice, 0, slice.size)
    while (true) {
      val bytes = session.dnsTcpBuffer.toByteArray()
      if (bytes.size < 2) break
      val msgLen = ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF)
      if (msgLen <= 0 || msgLen > 4096) {
        session.dnsTcpBuffer.reset()
        break
      }
      if (bytes.size < 2 + msgLen) break
      val query = bytes.copyOfRange(2, 2 + msgLen)
      val remaining = bytes.copyOfRange(2 + msgLen, bytes.size)
      session.dnsTcpBuffer.reset()
      if (remaining.isNotEmpty()) {
        session.dnsTcpBuffer.write(remaining, 0, remaining.size)
      }
      scope.launch {
        val response = dnsFilter.handleDnsQuery(query) ?: return@launch
        pendingActions.add {
          if (session.state == TcpState.CLOSED || tcpSessions[session.key] !== session) {
            return@add
          }
          val framed = ByteArray(2 + response.size)
          framed[0] = ((response.size ushr 8) and 0xFF).toByte()
          framed[1] = (response.size and 0xFF).toByte()
          System.arraycopy(response, 0, framed, 2, response.size)
          val maxSeg = if (session.isIpv6) 1440 else 1460
          var offset = 0
          while (offset < framed.size) {
            val chunkLen = (framed.size - offset).coerceAtMost(maxSeg)
            val chunk = framed.copyOfRange(offset, offset + chunkLen)
            val pkt =
              buildSessionTcpPacket(
                session = session,
                flags = IpPacket.TCP_PSH or IpPacket.TCP_ACK,
                payload = chunk,
              )
            session.mySeq = (session.mySeq + chunkLen.toLong()) and 0xFFFFFFFFL
            enqueuePriorityToTun(pkt)
            offset += chunkLen
          }
        }
        try {
          selector.wakeup()
        } catch (_: Exception) {
        }
      }
    }
  }

  private fun onTcpConnected(session: TcpSession) {
    session.state = TcpState.ESTABLISHED
    val synAck =
      if (session.isIpv6) {
        IpPacket.buildIpv6TcpSynAckPacket(
          srcIp = session.serverIp,
          srcPort = session.serverPort,
          dstIp = session.clientIp,
          dstPort = session.clientPort,
          seqNum = session.mySeq,
          ackNum = session.theirSeq,
          mss = 1440,
          window = 65535,
        )
      } else {
        IpPacket.buildTcpSynAckPacket(
          srcIp = session.serverIp,
          srcPort = session.serverPort,
          dstIp = session.clientIp,
          dstPort = session.clientPort,
          seqNum = session.mySeq,
          ackNum = session.theirSeq,
          mss = 1460,
          window = 65535,
        )
      }
    session.mySeq = (session.mySeq + 1) and 0xFFFFFFFFL
    enqueuePriorityToTun(synAck)
  }

  private suspend fun runSelectorLoop() {
    val readBuf4 = ByteBuffer.allocate(1460)
    val readBuf6 = ByteBuffer.allocate(1440)
    val udpBuf = ByteBuffer.allocate(4096)

    while (running.get()) {
      while (true) {
        val action = pendingActions.poll() ?: break
        try {
          action()
        } catch (_: Exception) {
        }
      }

      val ready =
        try {
          selector.select(50L)
        } catch (_: Exception) {
          break
        }
      if (ready == 0) continue

      val iter = selector.selectedKeys().iterator()
      while (iter.hasNext()) {
        val key = iter.next()
        iter.remove()
        if (!key.isValid) continue

        when (val attachment = key.attachment()) {
          is TcpSession ->
            handleTcpSelection(
              key,
              attachment,
              if (attachment.isIpv6) readBuf6 else readBuf4,
            )
          is UdpSession -> handleUdpSelection(key, attachment, udpBuf)
        }
      }
    }
  }

  private suspend fun handleTcpSelection(
    selKey: SelectionKey,
    session: TcpSession,
    readBuf: ByteBuffer,
  ) {
    val channel = session.channel ?: return
    try {
      if (selKey.isConnectable) {
        if (channel.finishConnect()) {
          onTcpConnected(session)
          val ops =
            if (session.pendingOutbound.isNotEmpty() || session.clientFinReceived) {
              SelectionKey.OP_READ or SelectionKey.OP_WRITE
            } else {
              SelectionKey.OP_READ
            }
          selKey.interestOps(ops)
        }
      }

      if (selKey.isValid && selKey.isWritable) {
        while (true) {
          val buf = session.pendingOutbound.peek() ?: break
          channel.write(buf)
          if (buf.hasRemaining()) break
          session.pendingOutbound.poll()
        }
        if (session.pendingOutbound.isEmpty()) {
          selKey.interestOps(selKey.interestOps() and SelectionKey.OP_WRITE.inv())
          if (session.clientFinReceived && !session.clientShutdownDone) {
            session.clientShutdownDone = true
            try {
              channel.shutdownOutput()
            } catch (_: Exception) {
            }
          }
        }
      }

      if (selKey.isValid && selKey.isReadable) {
        var chunks = 0
        while (chunks < 32 && selKey.isValid && running.get()) {
          val inFlight = signedSeqDiff(session.mySeq, session.ackedByClientSeq).coerceAtLeast(0L)
          if (inFlight >= session.clientWindow.toLong()) {
            // Pause server reads cleanly until client ACK advances window
            selKey.interestOps(selKey.interestOps() and SelectionKey.OP_READ.inv())
            break
          }
          readBuf.clear()
          val bytesRead = channel.read(readBuf)
          if (bytesRead > 0) {
            chunks++
            session.lastActivityMs = System.currentTimeMillis()
            val data = ByteArray(bytesRead)
            readBuf.flip()
            readBuf.get(data)

            val pkt =
              buildSessionTcpPacket(
                session = session,
                flags = IpPacket.TCP_PSH or IpPacket.TCP_ACK,
                payload = data,
              )
            session.mySeq = (session.mySeq + bytesRead.toLong()) and 0xFFFFFFFFL
            try {
              outboundToTun.send(pkt)
            } catch (_: Exception) {
              break
            }
          } else if (bytesRead == 0) {
            break
          } else {
            if (!session.serverFinSent) {
              session.serverFinSent = true
              session.serverFinAtMs = System.currentTimeMillis()
              val finPkt =
                buildSessionTcpPacket(
                  session = session,
                  flags = IpPacket.TCP_FIN or IpPacket.TCP_ACK,
                )
              session.mySeq = (session.mySeq + 1) and 0xFFFFFFFFL
              enqueuePriorityToTun(finPkt)
            }
            if (session.clientFinReceived) {
              closeTcpSession(session, sendRst = false)
              tcpSessions.remove(session.key)
            } else {
              // Keep session momentarily in SERVER_FIN_WAIT so client's FIN/ACK isn't answered with RST
              session.state = TcpState.SERVER_FIN_WAIT
              selKey.cancel()
              try {
                channel.close()
              } catch (_: Exception) {
              }
            }
            break
          }
        }
      }
    } catch (_: Exception) {
      if (session.state == TcpState.CONNECTING) {
        (vpnService as? HubVpnService)?.reportConnectFailure(session.boundNetwork)
      }
      closeTcpSession(session, sendRst = true)
      tcpSessions.remove(session.key)
    }
  }

  private fun handleUdpSelection(
    selKey: SelectionKey,
    session: UdpSession,
    udpBuf: ByteBuffer,
  ) {
    try {
      if (!selKey.isReadable) return
      var reads = 0
      while (reads < 12 && selKey.isValid) {
        udpBuf.clear()
        val read = session.channel.read(udpBuf)
        if (read <= 0) break
        reads++
        session.lastActivityMs = System.currentTimeMillis()
        val data = ByteArray(read)
        udpBuf.flip()
        udpBuf.get(data)
        val pkt =
          if (session.isIpv6) {
            IpPacket.buildIpv6UdpPacket(
              srcIp = session.serverIp,
              srcPort = session.serverPort,
              dstIp = session.clientIp,
              dstPort = session.clientPort,
              payload = data,
            )
          } else {
            IpPacket.buildUdpPacket(
              srcIp = session.serverIp,
              srcPort = session.serverPort,
              dstIp = session.clientIp,
              dstPort = session.clientPort,
              payload = data,
            )
          }
        enqueueDataToTun(pkt)
      }
    } catch (_: Exception) {
      udpSessions.remove(session.key)
      releaseSessionNetwork(session)
      try {
        session.channel.close()
      } catch (_: Exception) {
      }
    }
  }

  private fun buildSessionTcpPacket(
    session: TcpSession,
    flags: Int,
    payload: ByteArray = EMPTY_BYTES,
  ): ByteArray =
    if (session.isIpv6) {
      IpPacket.buildIpv6TcpPacket(
        srcIp = session.serverIp,
        srcPort = session.serverPort,
        dstIp = session.clientIp,
        dstPort = session.clientPort,
        seqNum = session.mySeq,
        ackNum = session.theirSeq,
        flags = flags,
        payload = payload,
      )
    } else {
      IpPacket.buildTcpPacket(
        srcIp = session.serverIp,
        srcPort = session.serverPort,
        dstIp = session.clientIp,
        dstPort = session.clientPort,
        seqNum = session.mySeq,
        ackNum = session.theirSeq,
        flags = flags,
        payload = payload,
      )
    }

  private fun sendTcpAck(session: TcpSession) {
    sendTcpAckPacket(
      isIpv6 = session.isIpv6,
      srcIp = session.serverIp,
      srcPort = session.serverPort,
      dstIp = session.clientIp,
      dstPort = session.clientPort,
      seq = session.mySeq,
      ack = session.theirSeq,
    )
  }

  private fun sendTcpAckPacket(
    isIpv6: Boolean,
    srcIp: ByteArray,
    srcPort: Int,
    dstIp: ByteArray,
    dstPort: Int,
    seq: Long,
    ack: Long,
  ) {
    val ackPkt =
      if (isIpv6) {
        IpPacket.buildIpv6TcpPacket(
          srcIp = srcIp,
          srcPort = srcPort,
          dstIp = dstIp,
          dstPort = dstPort,
          seqNum = seq,
          ackNum = ack,
          flags = IpPacket.TCP_ACK,
        )
      } else {
        IpPacket.buildTcpPacket(
          srcIp = srcIp,
          srcPort = srcPort,
          dstIp = dstIp,
          dstPort = dstPort,
          seqNum = seq,
          ackNum = ack,
          flags = IpPacket.TCP_ACK,
        )
      }
    enqueuePriorityToTun(ackPkt)
  }

  private fun enqueuePriorityToTun(packet: ByteArray) {
    if (!running.get()) return
    try {
      priorityToTun.trySend(packet)
    } catch (_: Exception) {
    }
  }

  private fun enqueueDataToTun(packet: ByteArray) {
    if (!running.get()) return
    try {
      outboundToTun.trySend(packet)
    } catch (_: Exception) {
    }
  }

  private fun sendTcpRst(
    isIpv6: Boolean,
    srcIp: ByteArray,
    srcPort: Int,
    dstIp: ByteArray,
    dstPort: Int,
    seq: Long,
    ack: Long,
  ) {
    val rst =
      if (isIpv6) {
        IpPacket.buildIpv6TcpRstPacket(
          srcIp = srcIp,
          srcPort = srcPort,
          dstIp = dstIp,
          dstPort = dstPort,
          seqNum = seq,
          ackNum = ack,
        )
      } else {
        IpPacket.buildTcpPacket(
          srcIp = srcIp,
          srcPort = srcPort,
          dstIp = dstIp,
          dstPort = dstPort,
          seqNum = seq,
          ackNum = ack,
          flags = IpPacket.TCP_RST or IpPacket.TCP_ACK,
        )
      }
    enqueuePriorityToTun(rst)
  }

  private fun closeTcpSession(session: TcpSession, sendRst: Boolean) {
    session.state = TcpState.CLOSED
    releaseSessionNetwork(session)
    if (sendRst) {
      sendTcpRst(
        session.isIpv6,
        session.serverIp,
        session.serverPort,
        session.clientIp,
        session.clientPort,
        session.mySeq,
        session.theirSeq,
      )
    }
    try {
      session.channel?.close()
    } catch (_: Exception) {
    }
  }

  private fun cleanupIdleSessions() {
    val now = System.currentTimeMillis()
    val tcpCutoff = now - 90_000L
    val finWaitCutoff = now - 8_000L
    val udpCutoff = now - 45_000L
    pendingActions.add {
      val tcpIt = tcpSessions.entries.iterator()
      while (tcpIt.hasNext()) {
        val entry = tcpIt.next()
        val s = entry.value
        val staleFinWait = s.state == TcpState.SERVER_FIN_WAIT && s.serverFinAtMs in 1 until finWaitCutoff
        if (staleFinWait || s.lastActivityMs < tcpCutoff) {
          closeTcpSession(s, sendRst = false)
          tcpIt.remove()
        }
      }
      val udpIt = udpSessions.entries.iterator()
      while (udpIt.hasNext()) {
        val entry = udpIt.next()
        if (entry.value.lastActivityMs < udpCutoff) {
          releaseSessionNetwork(entry.value)
          try {
            entry.value.channel.close()
          } catch (_: Exception) {
          }
          udpIt.remove()
        }
      }
    }
    try {
      selector.wakeup()
    } catch (_: Exception) {
    }
  }

  private fun releaseSessionNetwork(session: TcpSession) {
    if (!session.networkReleased && session.boundNetwork != null) {
      session.networkReleased = true
      releaseAcquiredNetwork(session.boundNetwork)
    }
  }

  private fun releaseSessionNetwork(session: UdpSession) {
    if (!session.networkReleased && session.boundNetwork != null) {
      session.networkReleased = true
      releaseAcquiredNetwork(session.boundNetwork)
    }
  }

  private fun releaseAcquiredNetwork(network: Network?) {
    if (network == null) return
    val hub = vpnService as? HubVpnService
    if (hub != null) {
      hub.releaseFlowNetwork(network)
    } else {
      trafficBalancer.releaseFlowNetwork(network)
    }
  }

  private fun selectBalancedWifiNetwork(flowHash: Int): Network? {
    val hub = vpnService as? HubVpnService
    hub?.selectNetworkForFlow(flowHash)?.let { return it }
    val app = vpnService.application as? com.example.WiFiHubApplication ?: return null
    val cm = vpnService.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    val nets = app.container.connectionManager.allActiveNetworks()
    if (nets.isNotEmpty()) {
      return nets[kotlin.math.abs(flowHash) % nets.size]
    }
    return WifiEventsFlow.findBestUnderlyingInternetNetwork(cm)
  }

  private fun signedSeqDiff(a: Long, b: Long): Long = ((a - b).toInt()).toLong()

  private sealed interface InspectionVerdict {
    data object NeedMoreData : InspectionVerdict

    data object Allow : InspectionVerdict

    data object Block : InspectionVerdict
  }

  companion object {
    private const val MAX_TLS_INSPECT_BYTES = 4096
    private const val LOOPBACK_IPV4_INT = (127 shl 24) or 1
    private val EMPTY_BYTES = ByteArray(0)

    private val DOH_SERVER_IPV4_INTS =
      setOf(
        // Google DNS DoH
        ipv4Int(8, 8, 8, 8),
        ipv4Int(8, 8, 4, 4),
        // Cloudflare DNS DoH
        ipv4Int(1, 1, 1, 1),
        ipv4Int(1, 0, 0, 1),
        ipv4Int(1, 1, 1, 2),
        ipv4Int(1, 0, 0, 2),
        ipv4Int(1, 1, 1, 3),
        ipv4Int(1, 0, 0, 3),
        ipv4Int(104, 16, 248, 249),
        ipv4Int(104, 16, 249, 249),
        ipv4Int(104, 16, 132, 229),
        ipv4Int(104, 16, 133, 229),
        // Quad9 DNS DoH
        ipv4Int(9, 9, 9, 9),
        ipv4Int(149, 112, 112, 112),
        ipv4Int(9, 9, 9, 10),
        ipv4Int(149, 112, 112, 10),
        ipv4Int(9, 9, 9, 11),
        ipv4Int(149, 112, 112, 11),
        // OpenDNS DoH
        ipv4Int(208, 67, 222, 222),
        ipv4Int(208, 67, 220, 220),
        // AdGuard DoH (port 443 only; UDP 53 handled separately via protected DnsFilter sockets)
        ipv4Int(94, 140, 14, 14),
        ipv4Int(94, 140, 15, 15),
        ipv4Int(94, 140, 14, 140),
        ipv4Int(94, 140, 14, 141),
        // NextDNS / ControlD / CleanBrowsing / Mullvad / DNS.SB DoH
        ipv4Int(45, 90, 28, 0),
        ipv4Int(45, 90, 30, 0),
        ipv4Int(76, 76, 2, 0),
        ipv4Int(76, 76, 10, 0),
        ipv4Int(185, 228, 168, 9),
        ipv4Int(185, 228, 169, 9),
        ipv4Int(194, 242, 2, 2),
        ipv4Int(185, 222, 222, 22),
        ipv4Int(45, 11, 45, 11),
      )

    private val DOH_SERVER_IPV6_KEYS: Set<IpKey> by lazy {
      listOf(
          "2001:4860:4860::8888",
          "2001:4860:4860::8844",
          "2606:4700:4700::1111",
          "2606:4700:4700::1001",
          "2606:4700:4700::1112",
          "2606:4700:4700::1002",
          "2606:4700:4700::1113",
          "2606:4700:4700::1003",
          "2620:fe::fe",
          "2620:fe::9",
          "2620:fe::fe:9",
          "2620:fe::fe:10",
          "2620:fe::fe:11",
          "2620:119:35::35",
          "2620:119:53::53",
          "2a10:50c0::ad1:ff",
          "2a10:50c0::ad2:ff",
        )
        .mapNotNull { host ->
          try {
            IpKey(InetAddress.getByName(host).address)
          } catch (_: Exception) {
            null
          }
        }
        .toSet()
    }

    private fun ipv4Int(a: Int, b: Int, c: Int, d: Int): Int =
      ((a and 0xFF) shl 24) or ((b and 0xFF) shl 16) or ((c and 0xFF) shl 8) or (d and 0xFF)

    internal fun isQuicPacket(packet: ByteArray, offset: Int, length: Int): Boolean {
      if (length < 7 || offset + 5 > packet.size) return false
      val firstByte = packet[offset].toInt() and 0xFF
      if ((firstByte and 0x80) == 0) return false
      val b1 = packet[offset + 1].toInt() and 0xFF
      val b2 = packet[offset + 2].toInt() and 0xFF
      val b3 = packet[offset + 3].toInt() and 0xFF
      val b4 = packet[offset + 4].toInt() and 0xFF
      val isQuicV1 = b1 == 0 && b2 == 0 && b3 == 0 && b4 == 1
      val isQuicV2 = b1 == 0x6b && b2 == 0x33 && b3 == 0x43 && b4 == 0xcf
      val isGoogleQuic = b1 == 'Q'.code && b2 == '0'.code
      return isQuicV1 || isQuicV2 || isGoogleQuic
    }

    internal fun extractHostHeaderOrSni(payload: ByteArray, dstPort: Int): String? {
      extractTlsSni(payload)?.let { return it }
      if (looksLikeHttpRequest(payload) || dstPort == 80 || dstPort == 8080) {
        return extractHttpHost(payload)
      }
      return null
    }

    private fun looksLikeHttpRequest(payload: ByteArray): Boolean {
      if (payload.size < 4) return false
      val prefix = String(payload, 0, payload.size.coerceAtMost(8), Charsets.US_ASCII)
      return prefix.startsWith("GET ") ||
        prefix.startsWith("POST ") ||
        prefix.startsWith("HEAD ") ||
        prefix.startsWith("PUT ") ||
        prefix.startsWith("DELETE ") ||
        prefix.startsWith("OPTIONS ") ||
        prefix.startsWith("CONNECT ") ||
        prefix.startsWith("PATCH ")
    }

    private fun looksLikeDohHttpPath(payload: ByteArray): Boolean {
      val firstLineEnd = payload.indexOf('\n'.code.toByte()).let { if (it == -1) payload.size else it }
      val firstLine =
        String(payload, 0, firstLineEnd.coerceAtMost(512), Charsets.US_ASCII).lowercase()
      return firstLine.contains("/dns-query")
    }

    internal fun extractHttpHost(payload: ByteArray): String? {
      val maxScan = payload.size.coerceAtMost(MAX_TLS_INSPECT_BYTES)
      val text = String(payload, 0, maxScan, Charsets.US_ASCII)
      val lines = text.split("\r\n", "\n")
      for (line in lines) {
        if (line.startsWith("Host:", ignoreCase = true)) {
          val host = line.substring(5).trim().substringBefore(':').lowercase()
          return host.takeIf { it.isNotEmpty() }
        }
      }
      return null
    }

    internal fun extractTlsSni(payload: ByteArray): String? {
      if (payload.size < 43) return null
      if ((payload[0].toInt() and 0xFF) != 0x16) return null
      if ((payload[5].toInt() and 0xFF) != 0x01) return null

      var pos = 43
      if (pos >= payload.size) return null
      val sessionIdLen = payload[pos].toInt() and 0xFF
      pos += 1 + sessionIdLen
      if (pos + 2 > payload.size) return null

      val cipherSuitesLen = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
      pos += 2 + cipherSuitesLen
      if (pos >= payload.size) return null

      val compMethodsLen = payload[pos].toInt() and 0xFF
      pos += 1 + compMethodsLen
      if (pos + 2 > payload.size) return null

      val extensionsLen = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
      pos += 2
      val extensionsEnd = (pos + extensionsLen).coerceAtMost(payload.size)

      while (pos + 4 <= extensionsEnd) {
        val extType = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
        val extLen = ((payload[pos + 2].toInt() and 0xFF) shl 8) or (payload[pos + 3].toInt() and 0xFF)
        pos += 4
        if (pos + extLen > extensionsEnd) break
        if (extType == 0x0000 && extLen >= 5) {
          val listLen = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
          var sniPos = pos + 2
          val sniEnd = (sniPos + listLen).coerceAtMost(pos + extLen)
          while (sniPos + 3 <= sniEnd) {
            val nameType = payload[sniPos].toInt() and 0xFF
            val nameLen = ((payload[sniPos + 1].toInt() and 0xFF) shl 8) or (payload[sniPos + 2].toInt() and 0xFF)
            sniPos += 3
            if (sniPos + nameLen > sniEnd) break
            if (nameType == 0 && nameLen > 0) {
              return String(payload, sniPos, nameLen, Charsets.US_ASCII).lowercase()
            }
            sniPos += nameLen
          }
        }
        pos += extLen
      }
      return null
    }
  }
}
