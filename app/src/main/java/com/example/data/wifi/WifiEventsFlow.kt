package com.example.data.wifi

import android.annotation.SuppressLint
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.SupplicantState
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import com.example.domain.model.SecurityType
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.launch

data class ConnectedSnapshot(
  val ssid: String,
  val bssid: String,
  val rssi: Int,
  val frequencyMhz: Int,
  val securityType: SecurityType? = null,
)

data class ActiveWifiLink(
  val network: Network,
  val snapshot: ConnectedSnapshot,
  val isSpecifier: Boolean,
  val hasInternetCapability: Boolean = false,
  val linkSpeedMbps: Int = 0,
  val rttMs: Long = 0L,
  val connectedAtMs: Long = System.currentTimeMillis(),
)

object WifiEventsFlow {

  /**
   * Observes live TRANSPORT_WIFI networks that provide real connectivity, debouncing brief
   * capability/roam blips so active UI cards never flicker or drop falsely when Wi-Fi is on.
   */
  @SuppressLint("MissingPermission")
  fun connectedNetworkFlow(
    connectivityManager: ConnectivityManager,
    wifiManager: WifiManager,
    scope: CoroutineScope,
  ): Flow<ConnectedSnapshot?> = callbackFlow {
    val liveWifiNetworks = ConcurrentHashMap<Network, NetworkCapabilities?>()
    var activeNetworkRef: Network? = null
    var lastSnapshot: ConnectedSnapshot? =
      seedCurrentConnectedSnapshot(connectivityManager, wifiManager)
    trySend(lastSnapshot)

    var clearJob: Job? = null

    fun buildSnapshotFrom(
      network: Network,
      caps: NetworkCapabilities?,
    ): ConnectedSnapshot? {
      if (!wifiManager.isWifiEnabled) return null
      if (caps != null) {
        if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return null
      }
      val info = extractWifiInfo(caps, wifiManager)
      if (!isWifiInfoConnected(info)) return null
      val validBssid =
        info?.bssid?.takeIf {
          it.isNotBlank() && it != "02:00:00:00:00:00" && it != "00:00:00:00:00:00"
        }
      val ssid = cleanSsid(info?.ssid)
      val sameNetworkFallback = if (activeNetworkRef == network) lastSnapshot else null
      val resolvedSec = mapWifiInfoSecurityType(info) ?: sameNetworkFallback?.securityType
      return when {
        ssid != null ->
          ConnectedSnapshot(
            ssid = ssid,
            bssid = validBssid.orEmpty(),
            rssi = info?.rssi?.takeIf { it in -120..0 } ?: (sameNetworkFallback?.rssi ?: -65),
            frequencyMhz =
              info?.frequency?.takeIf { it > 0 } ?: (sameNetworkFallback?.frequencyMhz ?: 2412),
            securityType = resolvedSec,
          )
        sameNetworkFallback != null ->
          sameNetworkFallback.copy(
            bssid = validBssid ?: sameNetworkFallback.bssid,
            rssi = info?.rssi?.takeIf { it in -120..0 } ?: sameNetworkFallback.rssi,
            frequencyMhz = info?.frequency?.takeIf { it > 0 } ?: sameNetworkFallback.frequencyMhz,
            securityType = resolvedSec,
          )
        else -> null
      }
    }

    fun scheduleVerifiedClearIfNeeded() {
      clearJob?.cancel()
      clearJob =
        scope.launch(Dispatchers.IO) {
          delay(450L)
          val verifiedLive = findLiveWifiNetwork(connectivityManager)
          val verifiedSnap =
            verifiedLive?.let { buildSnapshotFrom(it.first, it.second) }
              ?: seedCurrentConnectedSnapshot(connectivityManager, wifiManager)
          if (verifiedSnap != null && wifiManager.isWifiEnabled) {
            if (verifiedLive != null) {
              liveWifiNetworks[verifiedLive.first] = verifiedLive.second
              activeNetworkRef = verifiedLive.first
            }
            lastSnapshot = verifiedSnap
            trySend(verifiedSnap)
          } else {
            liveWifiNetworks.clear()
            activeNetworkRef = null
            lastSnapshot = null
            trySend(null)
          }
        }
    }

    fun handleWifiUpdate(network: Network, caps: NetworkCapabilities?) {
      if (!wifiManager.isWifiEnabled) {
        clearJob?.cancel()
        liveWifiNetworks.clear()
        activeNetworkRef = null
        lastSnapshot = null
        trySend(null)
        return
      }

      if (caps != null) {
        if (
          !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        ) {
          liveWifiNetworks.remove(network)
          if (activeNetworkRef == network) {
            scheduleVerifiedClearIfNeeded()
          }
          return
        }
      }

      clearJob?.cancel()
      clearJob = null
      liveWifiNetworks[network] = caps
      val next = buildSnapshotFrom(network, caps)
      if (next != null) {
        activeNetworkRef = network
        lastSnapshot = next
        trySend(next)
      }
    }

    val handleOnLost: (Network) -> Unit = { lostNetwork ->
      liveWifiNetworks.remove(lostNetwork)
      clearJob?.cancel()

      if (!wifiManager.isWifiEnabled) {
        liveWifiNetworks.clear()
        activeNetworkRef = null
        lastSnapshot = null
        trySend(null)
      } else {
        val remaining = liveWifiNetworks.entries.firstOrNull()
        val replacement =
          remaining?.let { buildSnapshotFrom(it.key, it.value) }
        if (remaining != null && replacement != null) {
          activeNetworkRef = remaining.key
          lastSnapshot = replacement
          trySend(replacement)
        } else {
          scheduleVerifiedClearIfNeeded()
        }
      }
    }

    val request =
      NetworkRequest.Builder()
        .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        .build()

    val callback =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
          override fun onAvailable(network: Network) {
            handleWifiUpdate(network, connectivityManager.getNetworkCapabilities(network))
          }

          override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            handleWifiUpdate(network, caps)
          }

          override fun onLost(network: Network) {
            handleOnLost(network)
          }
        }
      } else {
        object : ConnectivityManager.NetworkCallback() {
          override fun onAvailable(network: Network) {
            handleWifiUpdate(network, connectivityManager.getNetworkCapabilities(network))
          }

          override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            handleWifiUpdate(network, caps)
          }

          override fun onLost(network: Network) {
            handleOnLost(network)
          }
        }
      }

    connectivityManager.registerNetworkCallback(request, callback)
    awaitClose {
      clearJob?.cancel()
      try {
        connectivityManager.unregisterNetworkCallback(callback)
      } catch (_: Exception) {
      }
    }
  }

  @SuppressLint("MissingPermission")
  fun seedCurrentConnectedSnapshot(
    connectivityManager: ConnectivityManager,
    wifiManager: WifiManager,
  ): ConnectedSnapshot? {
    if (!wifiManager.isWifiEnabled) return null
    val livePair = findLiveWifiNetwork(connectivityManager)
    val caps = livePair?.second
    val info = extractWifiInfo(caps, wifiManager) ?: return null
    if (!isWifiInfoConnected(info)) return null
    // Only synthesize from legacy connectionInfo when a system Wi-Fi network exists on CM
    if (livePair == null && findAllLiveWifiNetworks(connectivityManager).isEmpty()) return null
    val ssid = cleanSsid(info.ssid) ?: return null
    return ConnectedSnapshot(
      ssid = ssid,
      bssid = info.bssid.orEmpty(),
      rssi = info.rssi,
      frequencyMhz = info.frequency,
      securityType = mapWifiInfoSecurityType(info),
    )
  }

  fun isWifiInfoConnected(info: WifiInfo?): Boolean {
    if (info == null) return false
    if (info.supplicantState != SupplicantState.COMPLETED) return false
    @Suppress("DEPRECATION")
    if (info.networkId == -1 && cleanSsid(info.ssid) == null) return false
    return true
  }

  fun findLiveWifiNetwork(
    connectivityManager: ConnectivityManager
  ): Pair<Network, NetworkCapabilities>? {
    val active = connectivityManager.activeNetwork
    val activeCaps = active?.let { connectivityManager.getNetworkCapabilities(it) }
    if (
      active != null &&
        activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true &&
        activeCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
        activeCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    ) {
      return active to activeCaps
    }
    @Suppress("DEPRECATION")
    val networks = connectivityManager.allNetworks
    var internetWifi: Pair<Network, NetworkCapabilities>? = null
    for (net in networks) {
      val caps = connectivityManager.getNetworkCapabilities(net) ?: continue
      if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) continue
      if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
      if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
        return net to caps
      }
      if (internetWifi == null) {
        internetWifi = net to caps
      }
    }
    return internetWifi
  }

  fun findAllLiveWifiNetworks(
    connectivityManager: ConnectivityManager
  ): List<Pair<Network, NetworkCapabilities>> {
    val result = ArrayList<Pair<Network, NetworkCapabilities>>()
    @Suppress("DEPRECATION")
    val networks = connectivityManager.allNetworks
    for (net in networks) {
      val caps = connectivityManager.getNetworkCapabilities(net) ?: continue
      if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) continue
      if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
      result.add(net to caps)
    }
    return result
  }

  @SuppressLint("MissingPermission")
  fun findAllLiveWifiSnapshots(
    connectivityManager: ConnectivityManager,
    wifiManager: WifiManager,
  ): List<Pair<Network, ConnectedSnapshot>> {
    if (!wifiManager.isWifiEnabled) return emptyList()
    val results = ArrayList<Pair<Network, ConnectedSnapshot>>()
    for ((net, caps) in findAllLiveWifiNetworks(connectivityManager)) {
      if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
      val info = extractWifiInfo(caps, wifiManager) ?: continue
      if (!isWifiInfoConnected(info)) continue
      val ssid = cleanSsid(info.ssid) ?: continue
      results.add(
        net to
          ConnectedSnapshot(
            ssid = ssid,
            bssid = info.bssid.orEmpty(),
            rssi = info.rssi,
            frequencyMhz = info.frequency,
            securityType = mapWifiInfoSecurityType(info),
          )
      )
    }
    return results
  }

  fun findBestUnderlyingInternetNetwork(connectivityManager: ConnectivityManager): Network? {
    findLiveWifiNetwork(connectivityManager)?.let { (wifiNet, _) -> return wifiNet }
    val active = connectivityManager.activeNetwork
    if (active != null) {
      val caps = connectivityManager.getNetworkCapabilities(active)
      if (
        caps != null &&
          !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
          caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
      ) {
        return active
      }
    }
    @Suppress("DEPRECATION")
    val networks = connectivityManager.allNetworks
    var fallbackInternet: Network? = null
    for (net in networks) {
      val caps = connectivityManager.getNetworkCapabilities(net) ?: continue
      if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
      if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
      if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
        return net
      }
      if (fallbackInternet == null) {
        fallbackInternet = net
      }
    }
    return fallbackInternet
  }

  @SuppressLint("MissingPermission")
  fun extractWifiInfo(caps: NetworkCapabilities?, wifiManager: WifiManager): WifiInfo? {
    val transport =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        caps?.transportInfo as? WifiInfo
      } else {
        null
      }
    if (transport != null && isWifiInfoConnected(transport) && cleanSsid(transport.ssid) != null) {
      return transport
    }
    @Suppress("DEPRECATION")
    val legacy = runCatching { wifiManager.connectionInfo }.getOrNull()
    if (legacy != null && isWifiInfoConnected(legacy) && cleanSsid(legacy.ssid) != null) {
      return legacy
    }
    return transport?.takeIf { isWifiInfoConnected(it) }
      ?: legacy?.takeIf { isWifiInfoConnected(it) }
  }

  fun cleanSsid(rawSsid: String?): String? {
    val clean = rawSsid?.removeSurrounding("\"")?.trim() ?: return null
    if (clean.isEmpty() || clean.equals("<unknown ssid>", ignoreCase = true)) return null
    return clean
  }

  fun mapWifiInfoSecurityType(info: WifiInfo?): SecurityType? {
    if (info == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return null
    return when (info.currentSecurityType) {
      WifiInfo.SECURITY_TYPE_OPEN -> SecurityType.OPEN
      WifiInfo.SECURITY_TYPE_OWE -> SecurityType.OWE
      WifiInfo.SECURITY_TYPE_WEP -> SecurityType.WEP
      WifiInfo.SECURITY_TYPE_PSK -> SecurityType.WPA2
      WifiInfo.SECURITY_TYPE_SAE -> SecurityType.WPA3
      WifiInfo.SECURITY_TYPE_EAP -> SecurityType.ENTERPRISE
      WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE,
      WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT -> SecurityType.WPA3_ENTERPRISE
      else -> null
    }
  }
}
