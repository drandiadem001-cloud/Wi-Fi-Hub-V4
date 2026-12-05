package com.example.vpn

import android.net.Network
import com.example.domain.model.NetworkMetrics
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.abs

class TrafficBalancer {

  data class LinkCandidate(
    val network: Network,
    val linkSpeedMbps: Int = 0,
    val rssi: Int = -65,
    val rttMs: Long = 20L,
    val hasInternetCapability: Boolean = true,
  )

  internal data class HandleCandidate(
    val handle: Long,
    val linkSpeedMbps: Int = 0,
    val rssi: Int = -65,
    val rttMs: Long = 20L,
    val hasInternetCapability: Boolean = true,
  )

  private data class LinkRuntimeStats(
    val activeFlows: AtomicInteger = AtomicInteger(0),
    val recentFailures: AtomicInteger = AtomicInteger(0),
    val lastFailureAtMs: AtomicLong = AtomicLong(0L),
    val measuredRttMs: AtomicLong = AtomicLong(20L),
    val linkSpeedMbps: AtomicInteger = AtomicInteger(0),
    val rssi: AtomicInteger = AtomicInteger(-65),
  )

  private data class FlowBucket(
    val lastActiveMs: AtomicLong = AtomicLong(System.currentTimeMillis()),
    val bytesInWindow: AtomicInteger = AtomicInteger(0),
    val windowStartMs: AtomicLong = AtomicLong(System.currentTimeMillis()),
  )

  private val flows = ConcurrentHashMap<Long, FlowBucket>()
  private val linkStats = ConcurrentHashMap<Long, LinkRuntimeStats>()

  @Volatile private var currentMetrics = NetworkMetrics()

  fun updateMetrics(metrics: NetworkMetrics) {
    currentMetrics = metrics
  }

  fun recordNetworkMetrics(
    networkHandle: Long,
    linkSpeedMbps: Int,
    rssi: Int,
    rttMs: Long,
  ) {
    val stats = linkStats.computeIfAbsent(networkHandle) { LinkRuntimeStats() }
    if (linkSpeedMbps > 0) stats.linkSpeedMbps.set(linkSpeedMbps)
    if (rssi in -120..0) stats.rssi.set(rssi)
    if (rttMs > 0L) stats.measuredRttMs.set(rttMs)
  }

  fun selectNetworkForFlow(
    flowHash: Int,
    candidates: List<LinkCandidate>,
  ): Network? {
    if (candidates.isEmpty()) return null
    if (candidates.size == 1) {
      val only = candidates[0].network
      acquireFlowNetwork(only)
      return only
    }
    val chosenHandle =
      selectHandleForFlow(
        flowHash = flowHash,
        candidates =
          candidates.map {
            HandleCandidate(
              handle = it.network.networkHandle,
              linkSpeedMbps = it.linkSpeedMbps,
              rssi = it.rssi,
              rttMs = it.rttMs,
              hasInternetCapability = it.hasInternetCapability,
            )
          },
      ) ?: return null
    return candidates.firstOrNull { it.network.networkHandle == chosenHandle }?.network
      ?: candidates[0].network
  }

  internal fun selectHandleForFlow(
    flowHash: Int,
    candidates: List<HandleCandidate>,
  ): Long? {
    if (candidates.isEmpty()) return null
    if (candidates.size == 1) {
      val only = candidates[0].handle
      acquireFlowHandle(only)
      return only
    }

    val now = System.currentTimeMillis()
    var bestCandidate = candidates[0]
    var bestScore = Long.MIN_VALUE

    for (index in candidates.indices) {
      val candidate = candidates[index]
      val stats = linkStats.computeIfAbsent(candidate.handle) { LinkRuntimeStats() }

      val speed =
        candidate.linkSpeedMbps.takeIf { it > 0 }
          ?: stats.linkSpeedMbps.get().takeIf { it > 0 }
          ?: 54
      val rssi =
        candidate.rssi.takeIf { it in -120..0 }
          ?: stats.rssi.get().takeIf { it in -120..0 }
          ?: -65
      val rtt =
        candidate.rttMs.takeIf { it > 0L }
          ?: stats.measuredRttMs.get().takeIf { it > 0L }
          ?: 20L

      val activeCount = stats.activeFlows.get().coerceAtLeast(0)
      val failurePenalty =
        if (now - stats.lastFailureAtMs.get() < 12_000L) {
          stats.recentFailures.get() * 140L
        } else {
          0L
        }

      // Higher score wins: reward internet capability, link speed, RSSI, lower RTT, and fewer active flows.
      val capabilityBonus = if (candidate.hasInternetCapability) 60L else 0L
      val speedScore = (speed.coerceIn(10, 1200) / 5L)
      val signalScore = ((rssi + 100).coerceIn(0, 70)) * 2L
      val rttScore = (200L - rtt.coerceIn(5L, 200L)) / 2L
      val loadPenalty = activeCount * 55L
      val tieBreaker = ((abs(flowHash.toLong() + index) % candidates.size.toLong()) * 5L)

      val score = capabilityBonus + speedScore + signalScore + rttScore - loadPenalty - failurePenalty - tieBreaker
      if (score > bestScore) {
        bestScore = score
        bestCandidate = candidate
      }
    }

    acquireFlowHandle(bestCandidate.handle)
    return bestCandidate.handle
  }

  fun acquireFlowNetwork(network: Network?) {
    if (network == null) return
    acquireFlowHandle(network.networkHandle)
  }

  internal fun acquireFlowHandle(networkHandle: Long) {
    val stats = linkStats.computeIfAbsent(networkHandle) { LinkRuntimeStats() }
    stats.activeFlows.incrementAndGet()
  }

  fun releaseFlowNetwork(network: Network?) {
    if (network == null) return
    releaseFlowHandle(network.networkHandle)
  }

  internal fun releaseFlowHandle(networkHandle: Long) {
    val stats = linkStats[networkHandle] ?: return
    val updated = stats.activeFlows.decrementAndGet()
    if (updated < 0) {
      stats.activeFlows.set(0)
    }
  }

  fun reportConnectFailure(network: Network?) {
    if (network == null) return
    reportConnectFailureHandle(network.networkHandle)
  }

  internal fun reportConnectFailureHandle(networkHandle: Long) {
    val stats = linkStats.computeIfAbsent(networkHandle) { LinkRuntimeStats() }
    stats.lastFailureAtMs.set(System.currentTimeMillis())
    stats.recentFailures.incrementAndGet()
  }

  /**
   * Computes a lightweight per-flow pacing delay (in milliseconds, 0..8ms) to balance bandwidth
   * fairly across concurrent app flows and smooth latency spikes for interactive traffic.
   */
  fun computePacingDelayMs(flowKey: Long, payloadBytes: Int, isControlPacket: Boolean): Long {
    if (isControlPacket || payloadBytes <= 256) {
      return 0L
    }
    val now = System.currentTimeMillis()
    val bucket = flows.computeIfAbsent(flowKey) { FlowBucket() }
    bucket.lastActiveMs.set(now)

    val windowAge = now - bucket.windowStartMs.get()
    if (windowAge >= 200L) {
      bucket.windowStartMs.set(now)
      bucket.bytesInWindow.set(payloadBytes)
    } else {
      bucket.bytesInWindow.addAndGet(payloadBytes)
    }

    val activeFlowCount = flows.size.coerceAtLeast(1)
    if (activeFlowCount == 1 && currentMetrics.jitterMs < 20L) {
      return 0L
    }

    val fairWindowLimit = (64 * 1024) / activeFlowCount
    val used = bucket.bytesInWindow.get()
    return when {
      used > fairWindowLimit * 2 -> if (currentMetrics.jitterMs > 25L) 6L else 3L
      used > fairWindowLimit -> 1L
      else -> 0L
    }
  }

  fun pruneIdleFlows() {
    val cutoff = System.currentTimeMillis() - 30_000L
    val it = flows.entries.iterator()
    while (it.hasNext()) {
      if (it.next().value.lastActiveMs.get() < cutoff) {
        it.remove()
      }
    }
    val failCutoff = System.currentTimeMillis() - 15_000L
    for (stats in linkStats.values) {
      if (stats.lastFailureAtMs.get() < failCutoff && stats.recentFailures.get() > 0) {
        stats.recentFailures.set(0)
      }
    }
  }

  fun reset() {
    flows.clear()
    linkStats.values.forEach {
      it.activeFlows.set(0)
      it.recentFailures.set(0)
    }
  }
}
