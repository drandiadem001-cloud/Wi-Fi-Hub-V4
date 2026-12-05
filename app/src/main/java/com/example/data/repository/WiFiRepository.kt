package com.example.data.repository

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.os.Build
import com.example.data.local.SavedNetworkDao
import com.example.data.local.SavedNetworkEntity
import com.example.data.preferences.SettingsDataStore
import com.example.data.wifi.ActiveWifiLink
import com.example.data.wifi.ConnectedSnapshot
import com.example.data.wifi.ConnectionManager
import com.example.data.wifi.WifiEventsFlow
import com.example.domain.model.AccessPointCandidate
import com.example.domain.model.ConnectState
import com.example.domain.model.SecurityType
import com.example.domain.model.WiFiBand
import com.example.domain.model.WiFiNetwork
import com.example.util.PermissionHelper
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class WiFiRepository(
  private val context: Context,
  private val savedNetworkDao: SavedNetworkDao,
  private val connectionManager: ConnectionManager,
  private val settingsDataStore: SettingsDataStore,
) {
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private val wifiManager =
    context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
  private val connectivityManager =
    context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
  private val scanExecutor = Executors.newSingleThreadExecutor()

  private val _isWifiEnabled = MutableStateFlow(wifiManager.isWifiEnabled)
  val isWifiEnabled: StateFlow<Boolean> = _isWifiEnabled.asStateFlow()

  private val _hasScanPermission = MutableStateFlow(PermissionHelper.hasScanPermissions(context))
  val hasScanPermission: StateFlow<Boolean> = _hasScanPermission.asStateFlow()

  private data class CachedScanEntry(val result: ScanResult, val lastSeenMs: Long)

  private val scanCache = ConcurrentHashMap<String, CachedScanEntry>()
  private val _cachedScans = MutableStateFlow<List<ScanResult>>(emptyList())

  private val _systemConnectedSnapshots =
    MutableStateFlow(seedAllSystemSnapshots())

  val connectState: StateFlow<ConnectState> = connectionManager.connectState

  private val savedNetworksFlow = savedNetworkDao.observeAll()

  private var periodicScanJob: Job? = null
  private var connectedCollectorJob: Job? = null
  private var activeNetworkDropJob: Job? = null
  private var monitorsRegistered = false
  @Volatile private var lastScanTriggerMs = 0L

  val inAppWifiEnabled: StateFlow<Boolean> =
    settingsDataStore.inAppWifiEnabled.stateIn(scope, SharingStarted.Eagerly, true)

  val multiWifiEnabled: StateFlow<Boolean> =
    settingsDataStore.multiWifiEnabled.stateIn(scope, SharingStarted.Eagerly, false)

  private data class ConnectedInputs(
    val appLinks: List<ActiveWifiLink>,
    val systemSnapshots: List<ConnectedSnapshot>,
    val scans: List<ScanResult>,
    val saved: List<SavedNetworkEntity>,
    val wifiOn: Boolean,
    val inAppOn: Boolean,
  )

  val connectedNetworks: StateFlow<List<WiFiNetwork>> =
    combine(
        connectionManager.activeLinks,
        _systemConnectedSnapshots,
        _cachedScans,
        savedNetworksFlow,
        combine(_isWifiEnabled, inAppWifiEnabled) { wifiOn, inAppOn -> wifiOn to inAppOn },
      ) { appLinks, systemSnapshots, scans, saved, (wifiOn, inAppOn) ->
        ConnectedInputs(appLinks, systemSnapshots, scans, saved, wifiOn, inAppOn)
      }
      .map { inputs ->
        if (!inputs.wifiOn || !inputs.inAppOn) return@map emptyList()

        val mergedSnapshots = ArrayList<ConnectedSnapshot>(inputs.appLinks.size + inputs.systemSnapshots.size)
        val seenSsids = LinkedHashSet<String>()
        for (link in inputs.appLinks) {
          if (seenSsids.add(link.snapshot.ssid)) {
            mergedSnapshots.add(link.snapshot)
          }
        }
        for (sys in inputs.systemSnapshots) {
          if (seenSsids.add(sys.ssid)) {
            mergedSnapshots.add(sys)
          }
        }

        mergedSnapshots.map { snap ->
          val savedEntity = findSavedEntity(inputs.saved, snap.bssid, snap.ssid)
          val matchingScans = inputs.scans.filter { extractSsid(it) == snap.ssid }
          val bestScan =
            matchingScans.firstOrNull {
              snap.bssid.isNotBlank() && it.BSSID.equals(snap.bssid, ignoreCase = true)
            } ?: matchingScans.maxByOrNull { it.level }
          val security =
            bestScan?.let { parseSecurity(it.capabilities) }
              ?: snap.securityType
              ?: savedEntity?.securityName?.let { runCatching { SecurityType.valueOf(it) }.getOrNull() }
              ?: SecurityType.UNKNOWN
          val freq =
            if (snap.frequencyMhz > 0) snap.frequencyMhz
            else (bestScan?.frequency ?: 2412)
          val rssi = if (snap.rssi in -120..0) snap.rssi else (bestScan?.level ?: -65)
          WiFiNetwork(
            ssid = snap.ssid,
            bssid = snap.bssid.ifBlank { bestScan?.BSSID.orEmpty() },
            customName = savedEntity?.customName,
            rssi = rssi,
            signalLevel = rssiToLevel(rssi),
            frequencyMhz = freq,
            band = WiFiBand.fromFrequencyMhz(freq),
            security = security,
            isConnected = true,
            isSaved = savedEntity != null,
            isHidden = savedEntity?.isHidden ?: false,
            candidates =
              matchingScans.map { sr ->
                AccessPointCandidate(
                  bssid = sr.BSSID.orEmpty(),
                  rssi = sr.level,
                  frequencyMhz = sr.frequency,
                  band = WiFiBand.fromFrequencyMhz(sr.frequency),
                )
              },
          )
        }
      }
      .distinctUntilChanged()
      .stateIn(scope, SharingStarted.Eagerly, emptyList())

  val connectedNetwork: StateFlow<WiFiNetwork?> =
    connectedNetworks
      .map { it.firstOrNull() }
      .distinctUntilChanged()
      .stateIn(scope, SharingStarted.Eagerly, null)

  val nearbyNetworks: StateFlow<List<WiFiNetwork>> =
    combine(
        _cachedScans,
        connectedNetworks,
        savedNetworksFlow,
        _isWifiEnabled,
        inAppWifiEnabled,
      ) { scans, connectedList, saved, wifiOn, inAppOn ->
        if (!wifiOn || !inAppOn) return@combine emptyList()
        val connectedSsids = connectedList.map { it.ssid }.toHashSet()
        val grouped = scans.groupBy { extractSsid(it) }

        grouped.entries
          .mapNotNull { (ssid, results) ->
            if (ssid.isBlank()) return@mapNotNull null
            if (ssid in connectedSsids) return@mapNotNull null

            val best =
              results.maxWithOrNull(
                compareBy<ScanResult> { it.level }
                  .thenBy { WiFiBand.fromFrequencyMhz(it.frequency).rank }
              ) ?: return@mapNotNull null
            val bssid = best.BSSID.orEmpty()
            val savedEntity = findSavedEntity(saved, bssid, ssid)
            WiFiNetwork(
              ssid = ssid,
              bssid = bssid,
              customName = savedEntity?.customName,
              rssi = best.level,
              signalLevel = rssiToLevel(best.level),
              frequencyMhz = best.frequency,
              band = WiFiBand.fromFrequencyMhz(best.frequency),
              security = parseSecurity(best.capabilities),
              isConnected = false,
              isSaved = savedEntity != null,
              isHidden = savedEntity?.isHidden ?: false,
              candidates =
                results.map { sr ->
                  AccessPointCandidate(
                    bssid = sr.BSSID.orEmpty(),
                    rssi = sr.level,
                    frequencyMhz = sr.frequency,
                    band = WiFiBand.fromFrequencyMhz(sr.frequency),
                  )
                },
            )
          }
          .distinctBy { it.ssid }
          .sortedWith(
            compareByDescending<WiFiNetwork> { it.rssi }
              .thenByDescending { it.band.rank }
              .thenBy { it.displayName.lowercase(Locale.ROOT) }
          )
      }
      .distinctUntilChanged()
      .stateIn(scope, SharingStarted.Eagerly, emptyList())

  private val wifiStateReceiver =
    object : BroadcastReceiver() {
      override fun onReceive(context: Context?, intent: Intent?) {
        when (intent?.action) {
          WifiManager.WIFI_STATE_CHANGED_ACTION -> {
            val state =
              intent.getIntExtra(WifiManager.EXTRA_WIFI_STATE, WifiManager.WIFI_STATE_UNKNOWN)
            when (state) {
              WifiManager.WIFI_STATE_DISABLED,
              WifiManager.WIFI_STATE_DISABLING -> {
                _isWifiEnabled.value = false
                scanCache.clear()
                _cachedScans.value = emptyList()
                _systemConnectedSnapshots.value = emptyList()
                lastScanTriggerMs = 0L
                connectionManager.onWifiTurnedOff()
              }
              WifiManager.WIFI_STATE_ENABLED -> {
                _isWifiEnabled.value = true
                lastScanTriggerMs = 0L
                _systemConnectedSnapshots.value = seedAllSystemSnapshots()
                connectionManager.onWifiTurnedOn()
                triggerScan()
              }
              else -> {
                val enabled = wifiManager.isWifiEnabled
                _isWifiEnabled.value = enabled
                if (!enabled) {
                  scanCache.clear()
                  _cachedScans.value = emptyList()
                  _systemConnectedSnapshots.value = emptyList()
                  lastScanTriggerMs = 0L
                  connectionManager.onWifiTurnedOff()
                }
              }
            }
          }
          WifiManager.SCAN_RESULTS_AVAILABLE_ACTION -> {
            refreshScanResults()
          }
        }
      }
    }

  private var scanResultsCallback: Any? = null

  fun startMonitoring() {
    scope.launch {
      runCatching { settingsDataStore.restoreVaultToDaoIfNeeded(savedNetworkDao) }
    }
    refreshPermissionState()
    val wifiOn = wifiManager.isWifiEnabled
    _isWifiEnabled.value = wifiOn
    if (wifiOn) {
      _systemConnectedSnapshots.value = seedAllSystemSnapshots()
    } else {
      _systemConnectedSnapshots.value = emptyList()
    }

    if (!monitorsRegistered) {
      monitorsRegistered = true
      val filter =
        IntentFilter().apply {
          addAction(WifiManager.WIFI_STATE_CHANGED_ACTION)
          addAction(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION)
        }
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        context.registerReceiver(wifiStateReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
      } else {
        context.registerReceiver(wifiStateReceiver, filter)
      }

      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        val cb =
          object : WifiManager.ScanResultsCallback() {
            override fun onScanResultsAvailable() {
              refreshScanResults()
            }
          }
        scanResultsCallback = cb
        try {
          wifiManager.registerScanResultsCallback(scanExecutor, cb)
        } catch (_: SecurityException) {
        }
      }

      connectedCollectorJob =
        scope.launch {
          WifiEventsFlow.connectedNetworkFlow(connectivityManager, wifiManager, scope).collect {
            snapshot ->
            val liveAll = seedAllSystemSnapshots()
            _systemConnectedSnapshots.value =
              when {
                liveAll.isNotEmpty() -> liveAll
                snapshot != null -> listOf(snapshot)
                else -> emptyList()
              }
            if (snapshot == null && liveAll.isEmpty()) {
              connectionManager.verifyActiveConnectionHealth()
            }
          }
        }

      activeNetworkDropJob =
        scope.launch {
          var prevWasConnected = false
          connectionManager.activeNetwork.collect { net ->
            if (prevWasConnected && net == null && wifiManager.isWifiEnabled) {
              refreshScanResults()
            }
            prevWasConnected = net != null
          }
        }
    }

    refreshScanResults()
    startPeriodicScanning()
  }

  fun stopMonitoring() {
    periodicScanJob?.cancel()
    periodicScanJob = null
    connectedCollectorJob?.cancel()
    connectedCollectorJob = null
    activeNetworkDropJob?.cancel()
    activeNetworkDropJob = null
    if (monitorsRegistered) {
      monitorsRegistered = false
      runCatching { context.unregisterReceiver(wifiStateReceiver) }
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        val cb = scanResultsCallback as? WifiManager.ScanResultsCallback
        if (cb != null) {
          runCatching { wifiManager.unregisterScanResultsCallback(cb) }
        }
        scanResultsCallback = null
      }
    }
  }

  fun refreshPermissionState() {
    val granted = PermissionHelper.hasScanPermissions(context)
    _hasScanPermission.value = granted
    if (granted) {
      if (_systemConnectedSnapshots.value.isEmpty() && wifiManager.isWifiEnabled) {
        _systemConnectedSnapshots.value = seedAllSystemSnapshots()
      }
      refreshScanResults()
      triggerScan()
    }
  }

  fun triggerScan() {
    if (!PermissionHelper.hasScanPermissions(context) || !wifiManager.isWifiEnabled || !inAppWifiEnabled.value) return
    val now = System.currentTimeMillis()
    if (now - lastScanTriggerMs < 10_000L) {
      refreshScanResults()
      return
    }
    lastScanTriggerMs = now
    scope.launch {
      try {
        @Suppress("DEPRECATION") wifiManager.startScan()
      } catch (_: SecurityException) {
      }
      refreshScanResults()
    }
  }

  private fun startPeriodicScanning() {
    if (periodicScanJob != null) return
    periodicScanJob =
      scope.launch {
        while (isActive) {
          val wifiOn = wifiManager.isWifiEnabled
          _isWifiEnabled.value = wifiOn
          val inAppOn = inAppWifiEnabled.value
          if (!wifiOn || !inAppOn) {
            if (_systemConnectedSnapshots.value.isNotEmpty()) {
              _systemConnectedSnapshots.value = emptyList()
            }
            connectionManager.verifyActiveConnectionHealth()
          } else {
            val liveSnapshots = seedAllSystemSnapshots()
            val legacyConnected =
              WifiEventsFlow.isWifiInfoConnected(
                runCatching { @Suppress("DEPRECATION") wifiManager.connectionInfo }.getOrNull()
              )
            if (liveSnapshots.isNotEmpty()) {
              if (_systemConnectedSnapshots.value != liveSnapshots) {
                _systemConnectedSnapshots.value = liveSnapshots
              }
            } else if (!legacyConnected) {
              if (_systemConnectedSnapshots.value.isNotEmpty()) {
                _systemConnectedSnapshots.value = emptyList()
              }
              connectionManager.verifyActiveConnectionHealth()
            }
          }
          if (wifiOn && inAppOn && PermissionHelper.hasScanPermissions(context)) {
            val now = System.currentTimeMillis()
            if (now - lastScanTriggerMs >= 15_000L) {
              lastScanTriggerMs = now
              try {
                @Suppress("DEPRECATION") wifiManager.startScan()
              } catch (_: SecurityException) {
              }
            }
            refreshScanResults()
          }
          delay(2_500L)
        }
      }
  }

  @SuppressLint("MissingPermission")
  private fun refreshScanResults() {
    if (!PermissionHelper.hasScanPermissions(context)) return
    val results =
      try {
        wifiManager.scanResults.orEmpty()
      } catch (_: SecurityException) {
        emptyList()
      }

    val now = System.currentTimeMillis()
    if (results.isNotEmpty()) {
      for (sr in results) {
        val bssidKey = sr.BSSID?.lowercase(Locale.ROOT)?.takeIf { it.isNotBlank() } ?: continue
        scanCache[bssidKey] = CachedScanEntry(sr, now)
      }
    }

    val iter = scanCache.entries.iterator()
    while (iter.hasNext()) {
      if (now - iter.next().value.lastSeenMs > 95_000L) {
        iter.remove()
      }
    }

    _cachedScans.value = scanCache.values.map { it.result }

    if (
      wifiManager.isWifiEnabled &&
        inAppWifiEnabled.value &&
        connectionManager.activeNetwork.value == null &&
        _systemConnectedSnapshots.value.isEmpty() &&
        WifiEventsFlow.findLiveWifiNetwork(connectivityManager) == null
    ) {
      val visible =
        scanCache.values
          .mapNotNull { entry ->
            val sr = entry.result
            val ssid = extractSsid(sr)
            if (ssid.isBlank()) return@mapNotNull null
            WiFiNetwork(
              ssid = ssid,
              bssid = sr.BSSID.orEmpty(),
              customName = null,
              rssi = sr.level,
              signalLevel = rssiToLevel(sr.level),
              frequencyMhz = sr.frequency,
              band = WiFiBand.fromFrequencyMhz(sr.frequency),
              security = parseSecurity(sr.capabilities),
              isConnected = false,
              isSaved = false,
            )
          }
          .distinctBy { it.ssid }
      connectionManager.maybeAutoReconnectForVisibleNetworks(visible)
    }
  }

  private fun seedAllSystemSnapshots(): List<ConnectedSnapshot> {
    val all =
      WifiEventsFlow.findAllLiveWifiSnapshots(connectivityManager, wifiManager)
        .map { it.second }
        .distinctBy { it.ssid }
    if (all.isNotEmpty()) return all
    return listOfNotNull(WifiEventsFlow.seedCurrentConnectedSnapshot(connectivityManager, wifiManager))
  }

  fun clearConnectError() {
    connectionManager.clearError()
  }

  fun cancelConnectionAttempt() {
    connectionManager.cancelExplicitly()
  }

  fun connectToNetwork(network: WiFiNetwork, password: String) {
    connectionManager.startConnect(network, password)
  }

  suspend fun connectWithSavedIfAvailable(network: WiFiNetwork): Boolean =
    withContext(Dispatchers.IO) { connectionManager.connectWithSavedIfAvailable(network) }

  suspend fun setMultiWifiEnabled(enabled: Boolean) {
    withContext(Dispatchers.IO) { connectionManager.onMultiWifiModeChanged(enabled) }
  }

  suspend fun disconnectNetwork(ssid: String) {
    withContext(Dispatchers.IO) { connectionManager.disconnectNetwork(ssid) }
  }

  suspend fun renameNetwork(ssid: String, newName: String) {
    withContext(Dispatchers.IO) {
      val trimmed = newName.trim().takeIf { it.isNotEmpty() }
      val existing = savedNetworkDao.getBySsid(ssid)
      if (existing != null) {
        savedNetworkDao.updateCustomName(ssid, trimmed)
        settingsDataStore.updateSavedNetworkVaultCustomName(ssid, trimmed)
      } else {
        val current = connectedNetworks.value.firstOrNull { it.ssid == ssid } ?: connectedNetwork.value
        val entity =
          SavedNetworkEntity(
            ssid = ssid,
            bssid = current?.bssid.orEmpty(),
            customName = trimmed,
            securityName = (current?.security ?: SecurityType.UNKNOWN).name,
            bandLabel = (current?.band ?: WiFiBand.BAND_5_GHZ).label,
            lastConnectedAt = System.currentTimeMillis(),
            encryptedPassword = null,
            isHidden = current?.isHidden ?: false,
          )
        savedNetworkDao.upsert(entity)
        settingsDataStore.upsertSavedNetworkVault(entity, null)
      }
    }
  }

  suspend fun changeIdentity(ssid: String) {
    withContext(Dispatchers.IO) { connectionManager.rotateIdentityAndReconnect(ssid) }
  }

  suspend fun forgetNetwork(ssid: String) {
    withContext(Dispatchers.IO) { connectionManager.forgetNetwork(ssid) }
  }

  private fun findSavedEntity(
    saved: List<SavedNetworkEntity>,
    bssid: String,
    ssid: String,
  ): SavedNetworkEntity? {
    val cleanSsid = ssid.trim()
    saved.firstOrNull { it.ssid.trim() == cleanSsid }?.let { return it }
    if (bssid.isNotBlank() && bssid != "02:00:00:00:00:00" && bssid != "00:00:00:00:00:00") {
      saved.firstOrNull { it.bssid.equals(bssid, ignoreCase = true) }?.let { return it }
    }
    return null
  }

  @Suppress("DEPRECATION")
  private fun extractSsid(scanResult: ScanResult): String {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      val modern = scanResult.wifiSsid?.toString()?.removeSurrounding("\"")
      if (!modern.isNullOrBlank()) return modern
    }
    return scanResult.SSID.orEmpty().removeSurrounding("\"")
  }

  companion object {
    fun rssiToLevel(rssi: Int): Int =
      when {
        rssi >= -55 -> 3
        rssi >= -67 -> 2
        rssi >= -78 -> 1
        else -> 0
      }

    private val WPA1_TOKEN_REGEX = Regex("\\[WPA-(?!2)")

    fun parseSecurity(capabilities: String): SecurityType {
      val trimmed = capabilities.trim()
      if (trimmed.isEmpty()) return SecurityType.UNKNOWN
      val upper = trimmed.uppercase(Locale.ROOT)

      val hasEap = "EAP" in upper || "802.1X" in upper || "SUITE_B" in upper
      if (hasEap) {
        return if ("SUITE_B" in upper || "EAP_WPA3" in upper || "WPA3" in upper) {
          SecurityType.WPA3_ENTERPRISE
        } else {
          SecurityType.ENTERPRISE
        }
      }

      val hasSae = "SAE" in upper
      val hasPsk = "PSK" in upper
      val hasWpa1 = WPA1_TOKEN_REGEX.containsMatchIn(upper)
      val hasWpa2OrRsn = "[WPA2" in upper || "WPA2-" in upper || "[RSN" in upper || "RSN-" in upper

      if (hasSae && (hasPsk || hasWpa1)) return SecurityType.WPA2_WPA3
      if (hasSae) return SecurityType.WPA3
      if (hasWpa1 && hasWpa2OrRsn) return SecurityType.WPA_WPA2
      if (hasWpa2OrRsn) return SecurityType.WPA2
      if (hasWpa1) return SecurityType.WPA
      if (hasPsk) return SecurityType.WPA2
      if ("WEP" in upper) return SecurityType.WEP
      if ("OWE" in upper) return SecurityType.OWE

      return SecurityType.OPEN
    }
  }
}
