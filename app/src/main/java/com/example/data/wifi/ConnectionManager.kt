package com.example.data.wifi

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.net.wifi.WifiNetworkSpecifier
import android.net.wifi.WifiNetworkSuggestion
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import androidx.core.content.ContextCompat
import com.example.data.local.KeystoreCryptoHelper
import com.example.data.local.SavedNetworkDao
import com.example.data.local.SavedNetworkEntity
import com.example.data.preferences.SettingsDataStore
import com.example.domain.model.ConnectErrorType
import com.example.domain.model.ConnectResult
import com.example.domain.model.ConnectState
import com.example.domain.model.HiddenConnectionRoute
import com.example.domain.model.SecurityType
import com.example.domain.model.WiFiBand
import com.example.domain.model.WiFiNetwork
import com.example.service.NetworkBalancerService
import com.example.vpn.HubVpnService
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Application-owned singleton managing real infrastructure Wi-Fi connections in both single-link
 * mode and Multi-Wi-Fi concurrent mode, preserving all saved credentials cleanly in Room.
 */
class ConnectionManager(
  private val appContext: Context,
  private val savedNetworkDao: SavedNetworkDao,
  private val settingsDataStore: SettingsDataStore,
) {
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private val connectivityManager =
    appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
  private val wifiManager = appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager

  private val callbackThread = HandlerThread("WiFiHubNetworkCallback").apply { start() }
  private val callbackHandler = Handler(callbackThread.looper)

  private val requestMutex = Mutex()

  private data class ManagedLink(
    val ssid: String,
    val callback: ConnectivityManager.NetworkCallback,
    val isSpecifier: Boolean,
    var network: Network? = null,
    var snapshot: ConnectedSnapshot? = null,
    var hasInternetCapability: Boolean = false,
    var linkSpeedMbps: Int = 0,
    val connectedAtMs: Long = System.currentTimeMillis(),
    var lostDebounceJob: Job? = null,
  )

  private val managedLinks = ConcurrentHashMap<String, ManagedLink>()

  private val _activeLinks = MutableStateFlow<List<ActiveWifiLink>>(emptyList())
  val activeLinks: StateFlow<List<ActiveWifiLink>> = _activeLinks.asStateFlow()

  private val _activeNetwork = MutableStateFlow<Network?>(null)
  val activeNetwork: StateFlow<Network?> = _activeNetwork.asStateFlow()

  private val _activeConnectedSnapshot = MutableStateFlow<ConnectedSnapshot?>(null)
  val activeConnectedSnapshot: StateFlow<ConnectedSnapshot?> =
    _activeConnectedSnapshot.asStateFlow()

  private val _connectState = MutableStateFlow<ConnectState>(ConnectState.Idle)
  val connectState: StateFlow<ConnectState> = _connectState.asStateFlow()

  private val _pendingPasswordPrompt = MutableSharedFlow<WiFiNetwork>(extraBufferCapacity = 1)
  val pendingPasswordPrompt: SharedFlow<WiFiNetwork> = _pendingPasswordPrompt.asSharedFlow()

  private val _pendingSystemAddIntent = MutableSharedFlow<Intent>(extraBufferCapacity = 1)
  val pendingSystemAddIntent: SharedFlow<Intent> = _pendingSystemAddIntent.asSharedFlow()

  @Volatile private var pendingSuggestionCallback: ConnectivityManager.NetworkCallback? = null
  @Volatile private var activeDeferred: CompletableDeferred<ConnectResult>? = null
  @Volatile private var activeConnectJob: Job? = null
  @Volatile private var activeRequestSsid: String? = null
  @Volatile private var lastSuggested: WifiNetworkSuggestion? = null
  @Volatile private var specifierAutoReconnectUsed = false
  @Volatile private var autoReconnectJob: Job? = null
  @Volatile private var autoReconnectSuppressed = false
  @Volatile private var inAppWifiPower = true
  @Volatile private var multiWifiEnabled = false
  private val suggestionPriorityCounter = java.util.concurrent.atomic.AtomicInteger(100)
  private val perSsidCooldownUntilMs = ConcurrentHashMap<String, Long>()

  init {
    scope.launch {
      settingsDataStore.inAppWifiEnabled.collect { enabled ->
        inAppWifiPower = enabled
      }
    }
    scope.launch {
      settingsDataStore.multiWifiEnabled.collect { enabled ->
        multiWifiEnabled = enabled
      }
    }
  }

  fun isMultiWifiHardwareSupported(): Boolean {
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
      runCatching {
          wifiManager.isStaConcurrencyForMultiInternetSupported ||
            wifiManager.isStaConcurrencyForLocalOnlyConnectionsSupported ||
            wifiManager.isDualBandSimultaneousSupported
        }
        .getOrDefault(false)
    } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      runCatching {
          wifiManager.isStaConcurrencyForMultiInternetSupported ||
            wifiManager.isStaConcurrencyForLocalOnlyConnectionsSupported
        }
        .getOrDefault(false)
    } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      runCatching { wifiManager.isStaConcurrencyForLocalOnlyConnectionsSupported }
        .getOrDefault(false)
    } else {
      false
    }
  }

  private fun hasMultiInternetHardware(): Boolean {
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      runCatching { wifiManager.isStaConcurrencyForMultiInternetSupported }.getOrDefault(false)
    } else {
      false
    }
  }

  fun allActiveNetworks(): List<Network> {
    val result = LinkedHashSet<Network>()
    managedLinks.values
      .sortedWith(compareByDescending<ManagedLink> { it.hasInternetCapability }.thenByDescending { it.connectedAtMs })
      .forEach { link -> link.network?.let { result.add(it) } }
    for ((net, caps) in WifiEventsFlow.findAllLiveWifiNetworks(connectivityManager)) {
      if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) || result.isEmpty()) {
        result.add(net)
      }
    }
    return result.toList()
  }

  fun clearError() {
    if (_connectState.value is ConnectState.Failed) {
      _connectState.value = ConnectState.Idle
    }
  }

  fun startConnect(network: WiFiNetwork, password: String) {
    if (network.isSecured && password.isEmpty()) {
      _connectState.value = ConnectState.Failed(network.ssid, ConnectErrorType.PASSWORD_REQUIRED)
      return
    }

    autoReconnectSuppressed = false
    specifierAutoReconnectUsed = false
    inAppWifiPower = true
    perSsidCooldownUntilMs.clear()
    scope.launch { settingsDataStore.setInAppWifiEnabled(true) }
    launchConnect(network, password, persistPassword = true, fromAutoReconnect = false)
  }

  suspend fun connectWithSavedIfAvailable(network: WiFiNetwork): Boolean {
    if (!network.isSecured) {
      startConnect(network, "")
      return true
    }
    val resolved = findSavedEntityOrRestoreFromVault(network.ssid, network.bssid) ?: return false
    val decryptedPassword = resolved.second
    if (decryptedPassword.isEmpty()) return false
    autoReconnectSuppressed = false
    specifierAutoReconnectUsed = false
    inAppWifiPower = true
    perSsidCooldownUntilMs.clear()
    settingsDataStore.setInAppWifiEnabled(true)
    launchConnect(
      network = network,
      password = decryptedPassword,
      persistPassword = false,
      fromAutoReconnect = false,
    )
    return true
  }

  private suspend fun findSavedEntityOrRestoreFromVault(
    ssid: String,
    bssid: String,
  ): Pair<SavedNetworkEntity, String>? {
    val cleanSsid = ssid.trim()
    val direct =
      savedNetworkDao.getBySsid(ssid)
        ?: savedNetworkDao.getBySsid(cleanSsid)
        ?: savedNetworkDao.getAll().firstOrNull {
          it.ssid.trim() == cleanSsid ||
            (isValidMac(bssid) && it.bssid.equals(bssid, ignoreCase = true))
        }
    val directPassword =
      direct?.encryptedPassword?.let { KeystoreCryptoHelper.decrypt(it) }.orEmpty()
    if (direct != null && directPassword.isNotEmpty()) {
      return direct to directPassword
    }

    val vaultEntry = settingsDataStore.findInSavedNetworkVault(cleanSsid, bssid) ?: return null
    val vaultPassword = vaultEntry.password.orEmpty()
    if (vaultPassword.isEmpty()) return null

    val encPw = KeystoreCryptoHelper.encrypt(vaultPassword) ?: direct?.encryptedPassword
    val restoredEntity =
      SavedNetworkEntity(
        ssid = vaultEntry.ssid.ifBlank { cleanSsid },
        bssid = vaultEntry.bssid.ifBlank { direct?.bssid.orEmpty() },
        customName = direct?.customName ?: vaultEntry.customName,
        securityName = vaultEntry.securityName.ifBlank { direct?.securityName ?: SecurityType.WPA2.name },
        bandLabel = vaultEntry.bandLabel.ifBlank { direct?.bandLabel ?: WiFiBand.BAND_5_GHZ.label },
        lastConnectedAt = maxOf(vaultEntry.lastConnectedAt, direct?.lastConnectedAt ?: 0L),
        encryptedPassword = encPw,
        isHidden = vaultEntry.isHidden || direct?.isHidden == true,
      )
    savedNetworkDao.upsert(restoredEntity)
    return restoredEntity to vaultPassword
  }

  suspend fun setInAppWifiPower(enabled: Boolean) {
    inAppWifiPower = enabled
    settingsDataStore.setInAppWifiEnabled(enabled)
    if (!enabled) {
      autoReconnectSuppressed = true
      autoReconnectJob?.cancel()
      autoReconnectJob = null
      activeDeferred?.complete(ConnectResult.Cancelled)
      activeConnectJob?.cancel(CancellationException("In-app Wi-Fi turned off"))
      activeConnectJob = null
      activeRequestSsid = null
      unregisterAllCallbacksLocked()
      clearProcessBinding()
      publishActiveLinksState()
      _connectState.value = ConnectState.Idle
      NetworkBalancerService.stop(appContext)
      if (!settingsDataStore.adBlockerEnabled.first()) {
        HubVpnService.stop(appContext)
      } else {
        HubVpnService.updateUnderlyingNetworks(appContext, emptyList())
      }
    } else {
      autoReconnectSuppressed = false
      specifierAutoReconnectUsed = false
      perSsidCooldownUntilMs.clear()
      val activeNet = findActiveSystemWifiNetwork()
      if (activeNet != null && _activeNetwork.value == null) {
        _activeNetwork.value = activeNet
      }
      applyCurrentRouteServices(activeNet)
    }
  }

  suspend fun onMultiWifiModeChanged(enabled: Boolean) {
    multiWifiEnabled = enabled
    settingsDataStore.setMultiWifiEnabled(enabled)
    if (!enabled) {
      // Keep the primary (first / non-specifier) link alive and cleanly release secondary links
      requestMutex.withLock {
        val entries = managedLinks.entries.toList()
        val keepKey =
          entries.firstOrNull { !it.value.isSpecifier }?.key
            ?: entries.maxByOrNull { it.value.connectedAtMs }?.key
        for ((ssid, link) in entries) {
          if (ssid != keepKey) {
            releaseManagedLinkLocked(ssid, link)
          }
        }
        publishActiveLinksState()
      }
    } else {
      clearProcessBinding()
    }
    val allNets = allActiveNetworks()
    if (allNets.isNotEmpty()) {
      NetworkBalancerService.ensureStarted(appContext)
    }
    if (isVpnFeatureEnabled() && VpnService.prepare(appContext) == null) {
      HubVpnService.start(appContext, allNets.firstOrNull())
      HubVpnService.updateUnderlyingNetworks(appContext, allNets)
    } else if (!isVpnFeatureEnabled()) {
      HubVpnService.stop(appContext)
    }
  }

  private suspend fun shouldUseHiddenSpecifier(): Boolean {
    if (!settingsDataStore.hideWifiStatusIcon.first()) return false
    val route = settingsDataStore.hiddenConnectionRoute.first()
    return route == HiddenConnectionRoute.VPN || route == HiddenConnectionRoute.DNS
  }

  private suspend fun isVpnFeatureEnabled(): Boolean {
    return settingsDataStore.adBlockerEnabled.first() || shouldUseHiddenSpecifier()
  }

  private fun hasAnyActiveSpecifierLink(): Boolean =
    managedLinks.values.any { it.isSpecifier && it.network != null }

  suspend fun onHideWifiIconModeChanged(hidden: Boolean) {
    if (!hidden) {
      NetworkBalancerService.hideDnsStatusBarNotification(appContext)
      if (!isVpnFeatureEnabled()) {
        HubVpnService.stop(appContext)
      }
      restoreSuggestionModeIfCurrentlySpecifier()
      return
    }
    val route = settingsDataStore.hiddenConnectionRoute.first()
    onHiddenConnectionRouteChanged(route)
  }

  suspend fun onHiddenConnectionRouteChanged(route: HiddenConnectionRoute) {
    val activeNet = _activeNetwork.value ?: findActiveSystemWifiNetwork()
    val hideIcon = settingsDataStore.hideWifiStatusIcon.first()
    when (route) {
      HiddenConnectionRoute.VPN -> {
        NetworkBalancerService.hideDnsStatusBarNotification(appContext)
        if (hideIcon && VpnService.prepare(appContext) == null) {
          HubVpnService.start(appContext, activeNet)
          HubVpnService.updateUnderlyingNetworks(appContext, allActiveNetworks())
        }
        if (hideIcon) {
          switchCurrentConnectionToHiddenSpecifierIfSaved()
        }
      }
      HiddenConnectionRoute.DNS -> {
        if (hideIcon) {
          val currentDns = settingsDataStore.fastestDns.first()
          NetworkBalancerService.setDnsSignalEnabled(true, currentDns)
          NetworkBalancerService.refreshDnsNow(appContext)
          if (VpnService.prepare(appContext) == null) {
            HubVpnService.start(appContext, activeNet)
            HubVpnService.updateUnderlyingNetworks(appContext, allActiveNetworks())
          }
          switchCurrentConnectionToHiddenSpecifierIfSaved()
        }
      }
      HiddenConnectionRoute.NONE -> {
        NetworkBalancerService.hideDnsStatusBarNotification(appContext)
        if (!isVpnFeatureEnabled()) {
          HubVpnService.stop(appContext)
        }
        restoreSuggestionModeIfCurrentlySpecifier()
      }
    }
  }

  private suspend fun switchCurrentConnectionToHiddenSpecifierIfSaved() {
    if (!inAppWifiPower || !wifiManager.isWifiEnabled) return
    val currentSsid =
      _activeConnectedSnapshot.value?.ssid ?: currentConnectedWifiSsid() ?: return
    val alreadySpecifier =
      managedLinks[currentSsid]?.let { it.isSpecifier && it.network != null } == true
    if (alreadySpecifier || activeConnectJob?.isActive == true) return

    val saved = savedNetworkDao.getBySsid(currentSsid) ?: return
    val security =
      runCatching { SecurityType.valueOf(saved.securityName) }.getOrDefault(SecurityType.WPA2)
    val pw = KeystoreCryptoHelper.decrypt(saved.encryptedPassword).orEmpty()
    if (security != SecurityType.OPEN && security != SecurityType.OWE && pw.isEmpty()) return

    val snap = _activeConnectedSnapshot.value
    val target =
      WiFiNetwork(
        ssid = saved.ssid,
        bssid = saved.bssid,
        customName = saved.customName,
        rssi = snap?.rssi ?: -60,
        signalLevel = 2,
        frequencyMhz = snap?.frequencyMhz ?: 2437,
        band = WiFiBand.fromFrequencyMhz(snap?.frequencyMhz ?: 2437),
        security = security,
        isConnected = true,
        isSaved = true,
        isHidden = saved.isHidden,
      )
    launchConnect(target, pw, persistPassword = false, fromAutoReconnect = false)
  }

  private suspend fun restoreSuggestionModeIfCurrentlySpecifier() {
    val activeSpec = managedLinks.values.firstOrNull { it.isSpecifier }
    if (activeSpec == null) {
      clearProcessBinding()
      return
    }
    val previousSsid = activeSpec.snapshot?.ssid ?: activeSpec.ssid
    activeDeferred?.complete(ConnectResult.Cancelled)
    activeConnectJob?.cancel(CancellationException("Left hidden mode"))
    activeConnectJob = null
    activeRequestSsid = null
    unregisterAllCallbacksLocked()
    clearProcessBinding()
    publishActiveLinksState()

    if (inAppWifiPower && wifiManager.isWifiEnabled) {
      val saved = savedNetworkDao.getBySsid(previousSsid)
      if (saved != null) {
        val security =
          runCatching { SecurityType.valueOf(saved.securityName) }.getOrDefault(SecurityType.WPA2)
        val pw = KeystoreCryptoHelper.decrypt(saved.encryptedPassword).orEmpty()
        if (security == SecurityType.OPEN || security == SecurityType.OWE || pw.isNotEmpty()) {
          val target =
            WiFiNetwork(
              ssid = saved.ssid,
              bssid = saved.bssid,
              customName = saved.customName,
              rssi = -65,
              signalLevel = 2,
              frequencyMhz = 2437,
              band = WiFiBand.BAND_2_4_GHZ,
              security = security,
              isConnected = false,
              isSaved = true,
              isHidden = saved.isHidden,
            )
          launchConnect(target, pw, persistPassword = false, fromAutoReconnect = true)
        }
      }
    }
  }

  private suspend fun applyCurrentRouteServices(activeNet: Network?) {
    val allNets = allActiveNetworks()
    if (!hasAnyActiveSpecifierLink() || multiWifiEnabled) {
      // Never lock process to a single network when balancing across multiple interfaces
      clearProcessBinding()
    }
    val hideIcon = settingsDataStore.hideWifiStatusIcon.first()
    val route = settingsDataStore.hiddenConnectionRoute.first()
    if (hideIcon && route == HiddenConnectionRoute.DNS) {
      val currentDns = settingsDataStore.fastestDns.first()
      NetworkBalancerService.setDnsSignalEnabled(true, currentDns)
      NetworkBalancerService.refreshDnsNow(appContext)
    } else if (activeNet != null || allNets.isNotEmpty()) {
      NetworkBalancerService.ensureStarted(appContext)
    }
    val needsVpn = isVpnFeatureEnabled()
    if (needsVpn && VpnService.prepare(appContext) == null) {
      HubVpnService.start(appContext, activeNet ?: allNets.firstOrNull())
      HubVpnService.updateUnderlyingNetworks(appContext, allNets)
    } else {
      if (needsVpn && hasAnyActiveSpecifierLink() && activeNet != null && !multiWifiEnabled) {
        try {
          connectivityManager.bindProcessToNetwork(activeNet)
        } catch (_: Exception) {
        }
      }
      if (!needsVpn) {
        HubVpnService.stop(appContext)
      }
    }
  }

  private fun launchConnect(
    network: WiFiNetwork,
    password: String,
    persistPassword: Boolean,
    fromAutoReconnect: Boolean,
  ) {
    activeDeferred?.complete(ConnectResult.Cancelled)
    activeConnectJob?.cancel(CancellationException("Replaced by new connect request"))
    _connectState.value = ConnectState.Connecting(network.ssid)
    lateinit var launchedJob: Job
    launchedJob =
      scope.launch {
        val result = connectInternal(network, password, persistPassword = persistPassword)
        if (activeConnectJob !== launchedJob) return@launch
        when (result) {
          is ConnectResult.Success -> {
            perSsidCooldownUntilMs.remove(network.ssid)
            _connectState.value = ConnectState.Idle
          }
          ConnectResult.Failed -> {
            if (fromAutoReconnect) {
              perSsidCooldownUntilMs[network.ssid] = System.currentTimeMillis() + 10_000L
              _connectState.value = ConnectState.Idle
            } else {
              _connectState.value = ConnectState.Failed(network.ssid, ConnectErrorType.FAILED)
            }
          }
          ConnectResult.Cancelled -> {
            _connectState.value = ConnectState.Idle
          }
        }
      }
    activeConnectJob = launchedJob
  }

  fun cancelExplicitly() {
    autoReconnectSuppressed = true
    autoReconnectJob?.cancel()
    activeDeferred?.complete(ConnectResult.Cancelled)
    activeConnectJob?.cancel(CancellationException("User cancelled"))
    activeConnectJob = null
    val pendingSsid = activeRequestSsid
    activeRequestSsid = null
    unregisterPendingSuggestionCallbackLocked()
    if (pendingSsid != null) {
      managedLinks[pendingSsid]?.let { link ->
        if (link.network == null) {
          releaseManagedLinkLocked(pendingSsid, link)
          publishActiveLinksState()
        }
      }
    }
    _connectState.value = ConnectState.Idle
  }

  fun onWifiTurnedOff() {
    autoReconnectSuppressed = false
    perSsidCooldownUntilMs.clear()
    autoReconnectJob?.cancel()
    autoReconnectJob = null
    activeDeferred?.complete(ConnectResult.Cancelled)
    activeConnectJob?.cancel(CancellationException("Wi-Fi turned off"))
    activeConnectJob = null
    activeRequestSsid = null
    unregisterAllCallbacksLocked()
    _connectState.value = ConnectState.Idle
    clearProcessBinding()
    publishActiveLinksState()
    NetworkBalancerService.stop(appContext)
    scope.launch {
      if (!settingsDataStore.adBlockerEnabled.first()) {
        HubVpnService.stop(appContext)
      } else {
        HubVpnService.updateUnderlyingNetworks(appContext, emptyList())
      }
    }
  }

  fun onWifiTurnedOn() {
    autoReconnectSuppressed = false
    perSsidCooldownUntilMs.clear()
    scope.launch {
      inAppWifiPower = settingsDataStore.inAppWifiEnabled.first()
      if (!inAppWifiPower) return@launch
      val allNets = allActiveNetworks()
      if (allNets.isNotEmpty()) {
        NetworkBalancerService.ensureStarted(appContext)
      }
      if (isVpnFeatureEnabled() && VpnService.prepare(appContext) == null) {
        HubVpnService.start(appContext, allNets.firstOrNull() ?: findActiveSystemWifiNetwork())
        HubVpnService.updateUnderlyingNetworks(appContext, allNets)
      }
    }
  }

  @SuppressLint("MissingPermission")
  fun maybeAutoReconnectForVisibleNetworks(visibleNetworks: List<WiFiNetwork>) {
    if (!inAppWifiPower || !wifiManager.isWifiEnabled || autoReconnectSuppressed) return
    val legacyConnected =
      WifiEventsFlow.isWifiInfoConnected(
        runCatching { @Suppress("DEPRECATION") wifiManager.connectionInfo }.getOrNull()
      )
    if (
      _activeNetwork.value != null ||
        managedLinks.values.any { it.network != null } ||
        activeConnectJob?.isActive == true ||
        findActiveSystemWifiNetwork() != null ||
        WifiEventsFlow.findLiveWifiNetwork(connectivityManager) != null ||
        legacyConnected
    ) {
      return
    }
    if (visibleNetworks.isEmpty() || autoReconnectJob?.isActive == true) return

    autoReconnectJob =
      scope.launch {
        delay(450L)
        if (!inAppWifiPower || !wifiManager.isWifiEnabled || autoReconnectSuppressed) return@launch
        val useSpecifier = shouldUseHiddenSpecifier()
        if (useSpecifier && specifierAutoReconnectUsed) {
          return@launch
        }
        val stillLegacyConnected =
          WifiEventsFlow.isWifiInfoConnected(
            runCatching { @Suppress("DEPRECATION") wifiManager.connectionInfo }.getOrNull()
          )
        if (
          _activeNetwork.value != null ||
            managedLinks.values.any { it.network != null } ||
            activeConnectJob?.isActive == true ||
            findActiveSystemWifiNetwork() != null ||
            WifiEventsFlow.findLiveWifiNetwork(connectivityManager) != null ||
            stillLegacyConnected
        ) {
          return@launch
        }
        var savedList = savedNetworkDao.getAll()
        if (savedList.isEmpty()) {
          runCatching { settingsDataStore.restoreVaultToDaoIfNeeded(savedNetworkDao) }
          savedList = savedNetworkDao.getAll()
        }
        if (savedList.isEmpty()) return@launch

        val now = System.currentTimeMillis()
        val visibleBySsid = visibleNetworks.associateBy { it.ssid.trim() }
        val rankedCandidates =
          savedList
            .mapNotNull { entity ->
              val cleanEntitySsid = entity.ssid.trim()
              val live = visibleBySsid[cleanEntitySsid] ?: return@mapNotNull null
              val cooldownUntil = perSsidCooldownUntilMs[live.ssid] ?: 0L
              if (cooldownUntil > now) return@mapNotNull null
              entity to live
            }
            .sortedByDescending { (_, live) -> live.rssi }

        for ((entity, liveNetwork) in rankedCandidates) {
          val security =
            runCatching { SecurityType.valueOf(entity.securityName) }.getOrDefault(liveNetwork.security)
          var password = KeystoreCryptoHelper.decrypt(entity.encryptedPassword).orEmpty()
          if (password.isEmpty()) {
            password = settingsDataStore.findInSavedNetworkVault(entity.ssid, entity.bssid)?.password.orEmpty()
          }
          if (security != SecurityType.OPEN && security != SecurityType.OWE && password.isEmpty()) continue

          if (useSpecifier) {
            specifierAutoReconnectUsed = true
          }
          val target =
            liveNetwork.copy(
              customName = entity.customName ?: liveNetwork.customName,
              isSaved = true,
              isHidden = entity.isHidden,
            )
          launchConnect(
            network = target,
            password = password,
            persistPassword = false,
            fromAutoReconnect = true,
          )
          break
        }
      }
  }

  suspend fun rotateIdentityAndReconnect(ssid: String) {
    settingsDataStore.rotateIdentity()
    if (isVpnFeatureEnabled() && VpnService.prepare(appContext) == null) {
      HubVpnService.rotateIdentity(appContext)
    }

    val saved = savedNetworkDao.getBySsid(ssid)
    var decryptedPassword = KeystoreCryptoHelper.decrypt(saved?.encryptedPassword).orEmpty()
    val resolvedSaved =
      if (saved != null && decryptedPassword.isNotEmpty()) {
        saved
      } else {
        val restored = findSavedEntityOrRestoreFromVault(ssid, "") ?: return
        decryptedPassword = restored.second
        restored.first
      }
    val security =
      runCatching { SecurityType.valueOf(resolvedSaved.securityName) }.getOrDefault(SecurityType.UNKNOWN)
    if (security != SecurityType.OPEN && security != SecurityType.OWE && decryptedPassword.isEmpty()) return

    val snap = managedLinks[ssid]?.snapshot ?: _activeConnectedSnapshot.value
    val network =
      WiFiNetwork(
        ssid = resolvedSaved.ssid,
        bssid = "",
        customName = resolvedSaved.customName,
        rssi = snap?.rssi ?: -65,
        signalLevel = 2,
        frequencyMhz = snap?.frequencyMhz ?: 5180,
        band = WiFiBand.BAND_5_GHZ,
        security = security,
        isConnected = true,
        isSaved = true,
        isHidden = resolvedSaved.isHidden,
      )
    connectInternal(network, decryptedPassword, persistPassword = false)
  }

  suspend fun disconnectNetwork(ssid: String) {
    requestMutex.withLock {
      if (activeRequestSsid == ssid) {
        activeDeferred?.complete(ConnectResult.Cancelled)
        activeConnectJob?.cancel(CancellationException("Disconnected network"))
        activeConnectJob = null
        activeRequestSsid = null
        unregisterPendingSuggestionCallbackLocked()
        _connectState.value = ConnectState.Idle
      }
      val link = managedLinks.remove(ssid)
      if (link != null) {
        releaseManagedLinkLocked(ssid, link)
      }
      if (managedLinks.isEmpty()) {
        clearProcessBinding()
      }
      publishActiveLinksState()
      val remaining = allActiveNetworks()
      if (remaining.isEmpty()) {
        val dnsKeep =
          inAppWifiPower &&
            wifiManager.isWifiEnabled &&
            settingsDataStore.hideWifiStatusIcon.first() &&
            settingsDataStore.hiddenConnectionRoute.first() == HiddenConnectionRoute.DNS
        if (!dnsKeep) {
          NetworkBalancerService.stop(appContext)
        }
        val adBlockerOn = settingsDataStore.adBlockerEnabled.first()
        if (!isVpnFeatureEnabled() || (!wifiManager.isWifiEnabled && !adBlockerOn)) {
          HubVpnService.stop(appContext)
        } else {
          HubVpnService.updateUnderlyingNetworks(appContext, emptyList())
        }
      } else {
        HubVpnService.updateUnderlyingNetworks(appContext, remaining)
      }
    }
  }

  suspend fun forgetNetwork(ssid: String) {
    autoReconnectSuppressed = false
    perSsidCooldownUntilMs.remove(ssid)
    autoReconnectJob?.cancel()
    removeSuggestionBySsid(ssid)
    disconnectNetwork(ssid)
    savedNetworkDao.deleteBySsid(ssid)
    val cleanSsid = ssid.trim()
    if (cleanSsid != ssid) {
      savedNetworkDao.deleteBySsid(cleanSsid)
    }
    settingsDataStore.removeSavedNetworkVault(ssid)
  }

  @SuppressLint("MissingPermission")
  private suspend fun connectInternal(
    network: WiFiNetwork,
    password: String,
    persistPassword: Boolean,
  ): ConnectResult {
    return requestMutex.withLock {
      if (!inAppWifiPower || !wifiManager.isWifiEnabled) {
        return@withLock ConnectResult.Failed
      }

      val isMulti = multiWifiEnabled
      val useHiddenSpecifier = shouldUseHiddenSpecifier()

      // Already connected in managedLinks to this exact SSID?
      managedLinks[network.ssid]?.network?.let { existingManagedNet ->
        val caps = connectivityManager.getNetworkCapabilities(existingManagedNet)
        if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) {
          persistConnectionToRoom(network, caps, password, persistPassword)
          applyCurrentRouteServices(existingManagedNet)
          return@withLock ConnectResult.Success(existingManagedNet)
        }
      }

      // Already connected as system active Wi-Fi to target SSID?
      findActiveSystemWifiNetwork(targetSsid = network.ssid)?.let { existingNet ->
        val existingCaps = connectivityManager.getNetworkCapabilities(existingNet)
        if (matchesTargetNetwork(network, existingCaps) && !useHiddenSpecifier) {
          val deferredNow = CompletableDeferred<ConnectResult>()
          activeDeferred = deferredNow
          activeRequestSsid = network.ssid
          val persistJob =
            completeSuggestionConnected(
              target = network,
              net = existingNet,
              caps = existingCaps,
              password = password,
              persistPassword = persistPassword,
              deferred = deferredNow,
              keepOtherLinks = isMulti,
            )
          persistJob.join()
          return@withLock ConnectResult.Success(existingNet)
        }
      }

      // Detect whether OTHER Wi-Fi networks are currently connected right now
      val otherSystemSsid = currentConnectedWifiSsid()?.takeIf { it != network.ssid }
      val otherManagedCount = managedLinks.count { it.key != network.ssid && it.value.network != null }
      val hasOtherConnectedWifi = otherSystemSsid != null || otherManagedCount > 0
      val multiInternetSupported = hasMultiInternetHardware()
      val localOnlyConcurrencySupported = isMultiWifiHardwareSupported()
      val keepOtherLinksForSuggestion = isMulti && multiInternetSupported

      // Hide-Icon mode requires Specifier; in Multi-Wi-Fi only use Specifier for secondary links when
      // hardware actually supports concurrent STA radios (and NOT multi-internet via suggestions).
      if (useHiddenSpecifier) {
        removeSuggestionBySsid(network.ssid)
        delay(150L)
        return@withLock connectViaSpecifierLocked(
          network = network,
          password = password,
          persistPassword = persistPassword,
          keepOtherLinks = isMulti && localOnlyConcurrencySupported,
          requirePreservedPrimaryInternet = false,
        )
      }
      if (isMulti && hasOtherConnectedWifi && !multiInternetSupported && localOnlyConcurrencySupported) {
        val hadPrimaryInternet = findActiveSystemWifiNetwork(excludeSsid = network.ssid) != null
        removeSuggestionBySsid(network.ssid)
        delay(150L)
        return@withLock connectViaSpecifierLocked(
          network = network,
          password = password,
          persistPassword = persistPassword,
          keepOtherLinks = true,
          requirePreservedPrimaryInternet = hadPrimaryInternet,
        )
      }

      // Single-STA switching or Single-Wi-Fi mode: release any stale secondary managed links cleanly
      if (!keepOtherLinksForSuggestion && (!isMulti || !localOnlyConcurrencySupported)) {
        clearProcessBinding()
        releaseOtherManagedLinksLocked(exceptSsid = network.ssid)
      }

      unregisterPendingSuggestionCallbackLocked()
      activeDeferred?.complete(ConnectResult.Cancelled)
      val deferred = CompletableDeferred<ConnectResult>()
      activeDeferred = deferred
      activeRequestSsid = network.ssid

      val suggestion =
        try {
          buildSuggestion(network, password)
        } catch (t: Throwable) {
          activeRequestSsid = null
          return@withLock ConnectResultMapper.mapThrowable(t)
        }

      // Remove only the previous suggestion for this SSID (if updating) or previous switched SSID;
      // never wipe all saved suggestions via removeNetworkSuggestions(emptyList()).
      val prevSuggestion = lastSuggested
      val prevSsid =
        if (prevSuggestion != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
          prevSuggestion.ssid
        } else {
          null
        }
      var status = WifiManager.STATUS_NETWORK_SUGGESTIONS_SUCCESS
      if (prevSuggestion == null || prevSsid != network.ssid || persistPassword) {
        if (!keepOtherLinksForSuggestion && prevSuggestion != null && prevSsid != network.ssid) {
          removeSpecificSuggestionLocked(prevSuggestion)
        }
        removeSuggestionBySsid(network.ssid)
        status =
          try {
            wifiManager.addNetworkSuggestions(listOf(suggestion))
          } catch (t: Throwable) {
            WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_INTERNAL
          }

        if (status == WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_ADD_DUPLICATE) {
          removeSuggestionBySsid(network.ssid)
          delay(120L)
          status =
            try {
              wifiManager.addNetworkSuggestions(listOf(suggestion))
            } catch (_: Throwable) {
              WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_INTERNAL
            }
        }
      }

      // If OS blocked background suggestions OR max suggestions reached, fall back in-app cleanly to Specifier
      if (status != WifiManager.STATUS_NETWORK_SUGGESTIONS_SUCCESS) {
        removeSuggestionBySsid(network.ssid)
        delay(150L)
        activeRequestSsid = null
        return@withLock connectViaSpecifierLocked(
          network = network,
          password = password,
          persistPassword = persistPassword,
          keepOtherLinks = keepOtherLinksForSuggestion,
          requirePreservedPrimaryInternet = false,
        )
      }
      lastSuggested = suggestion

      val monitorRequest =
        NetworkRequest.Builder()
          .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
          .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
          .build()

      var persistJob: Job? = null
      val callback =
        buildSuggestionMonitorCallback(
          target = network,
          password = password,
          persistPassword = persistPassword,
          deferred = deferred,
          keepOtherLinks = keepOtherLinksForSuggestion,
          onPersistStarted = { job -> persistJob = job },
        )
      pendingSuggestionCallback = callback

      val authFailed = java.util.concurrent.atomic.AtomicBoolean(false)
      val authReceiver =
        @Suppress("DEPRECATION")
        object : BroadcastReceiver() {
          override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
              WifiManager.SUPPLICANT_STATE_CHANGED_ACTION -> {
                val errorCode = intent.getIntExtra(WifiManager.EXTRA_SUPPLICANT_ERROR, -1)
                if (errorCode == WifiManager.ERROR_AUTHENTICATING && !deferred.isCompleted) {
                  authFailed.set(true)
                  deferred.complete(ConnectResult.Failed)
                }
              }
              WifiManager.ACTION_WIFI_NETWORK_SUGGESTION_POST_CONNECTION -> {
                val connectedSuggestion =
                  if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(
                      WifiManager.EXTRA_NETWORK_SUGGESTION,
                      WifiNetworkSuggestion::class.java,
                    )
                  } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(WifiManager.EXTRA_NETWORK_SUGGESTION)
                  }
                val sugSsid =
                  if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    connectedSuggestion?.ssid
                  } else {
                    null
                  }
                if ((sugSsid == null || sugSsid == network.ssid) && !deferred.isCompleted) {
                  findActiveSystemWifiNetwork(targetSsid = network.ssid)?.let { activeNet ->
                    val caps = connectivityManager.getNetworkCapabilities(activeNet)
                    persistJob =
                      completeSuggestionConnected(
                        target = network,
                        net = activeNet,
                        caps = caps,
                        password = password,
                        persistPassword = persistPassword,
                        deferred = deferred,
                        keepOtherLinks = isMulti,
                      )
                  }
                }
              }
            }
          }
        }

      @Suppress("DEPRECATION")
      val filter =
        IntentFilter().apply {
          addAction(WifiManager.SUPPLICANT_STATE_CHANGED_ACTION)
          addAction(WifiManager.ACTION_WIFI_NETWORK_SUGGESTION_POST_CONNECTION)
        }
      ContextCompat.registerReceiver(appContext, authReceiver, filter, ContextCompat.RECEIVER_EXPORTED)

      try {
        connectivityManager.registerNetworkCallback(monitorRequest, callback, callbackHandler)
      } catch (t: Throwable) {
        unregisterReceiverSafely(authReceiver)
        unregisterPendingSuggestionCallbackLocked()
        activeRequestSsid = null
        return@withLock ConnectResultMapper.mapThrowable(t)
      }

      if (!deferred.isCompleted) {
        try {
          @Suppress("DEPRECATION") wifiManager.startScan()
        } catch (_: SecurityException) {
        }
      }

      // Give Android enough time (15s) to display & accept "Allow suggested Wi-Fi networks?" + complete DHCP
      // before timing out, so switching doesn't collide prematurely with an internetless Specifier.
      val suggestionWaitMs = 15_000L
      val suggestionResult =
        try {
          withTimeoutOrNull(suggestionWaitMs) { deferred.await() }
        } catch (t: Throwable) {
          unregisterReceiverSafely(authReceiver)
          unregisterPendingSuggestionCallbackLocked()
          return@withLock ConnectResultMapper.mapThrowable(t)
        }

      unregisterReceiverSafely(authReceiver)

      if (suggestionResult is ConnectResult.Success) {
        persistJob?.join()
        managedLinks[network.ssid]?.let {
          if (pendingSuggestionCallback === callback) {
            pendingSuggestionCallback = null
          }
        }
        return@withLock suggestionResult
      }

      unregisterPendingSuggestionCallbackLocked()

      if (suggestionResult == ConnectResult.Cancelled || (suggestionResult == ConnectResult.Failed && authFailed.get())) {
        if (suggestionResult == ConnectResult.Failed) {
          removeSpecificSuggestionLocked(suggestion)
        }
        activeRequestSsid = null
        return@withLock suggestionResult
      }

      if (suggestionResult == ConnectResult.Failed) {
        removeSpecificSuggestionLocked(suggestion)
      }

      // Remove suggestion cleanly before falling back to Specifier so both don't contend on supplicant
      removeSuggestionBySsid(network.ssid)
      delay(200L)
      return@withLock connectViaSpecifierLocked(
        network = network,
        password = password,
        persistPassword = persistPassword,
        keepOtherLinks = keepOtherLinksForSuggestion,
        requirePreservedPrimaryInternet = false,
      )
    }
  }

  /**
   * Connects via WifiNetworkSpecifier cleanly inside the app:
   * - Used when Hide Wi-Fi Icon is enabled,
   * - Used as fallback when suggestion switching times out,
   * - Used in Multi-Wi-Fi mode on local-only STA concurrent hardware while guarding primary internet!
   */
  private suspend fun connectViaSpecifierLocked(
    network: WiFiNetwork,
    password: String,
    persistPassword: Boolean,
    keepOtherLinks: Boolean,
    requirePreservedPrimaryInternet: Boolean = false,
  ): ConnectResult {
    // Reuse if already active on specifier link
    managedLinks[network.ssid]?.let { existing ->
      val currentNet = existing.network
      if (
        existing.isSpecifier &&
          currentNet != null &&
          connectivityManager.getNetworkCapabilities(currentNet)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
      ) {
        persistConnectionToRoom(
          network,
          connectivityManager.getNetworkCapabilities(currentNet),
          password,
          persistPassword,
        )
        applyCurrentRouteServices(currentNet)
        return ConnectResult.Success(currentNet)
      }
    }

    if (!keepOtherLinks) {
      clearProcessBinding()
      releaseOtherManagedLinksLocked(exceptSsid = network.ssid)
      delay(150L)
    }

    activeDeferred?.complete(ConnectResult.Cancelled)
    val deferred = CompletableDeferred<ConnectResult>()
    activeDeferred = deferred
    activeRequestSsid = network.ssid

    val specifier =
      try {
        buildSpecifier(network, password)
      } catch (t: Throwable) {
        activeRequestSsid = null
        return ConnectResultMapper.mapThrowable(t)
      }

    val request =
      NetworkRequest.Builder()
        .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
        .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        .setNetworkSpecifier(specifier)
        .build()

    // Track per-SSID link cleanly BEFORE registering callback
    managedLinks.remove(network.ssid)?.let { old -> releaseManagedLinkLocked(network.ssid, old) }
    var persistJob: Job? = null
    val callback =
      buildSpecifierCallback(
        target = network,
        password = password,
        persistPassword = persistPassword,
        deferred = deferred,
        keepOtherLinks = keepOtherLinks,
        onPersistStarted = { job -> persistJob = job },
      )
    managedLinks[network.ssid] =
      ManagedLink(ssid = network.ssid, callback = callback, isSpecifier = true)

    try {
      connectivityManager.requestNetwork(request, callback, callbackHandler)
    } catch (t: Throwable) {
      managedLinks.remove(network.ssid)?.let { releaseManagedLinkLocked(network.ssid, it) }
      activeRequestSsid = null
      return ConnectResultMapper.mapThrowable(t)
    }

    val finalResult =
      try {
        withTimeoutOrNull(20_000L) { deferred.await() } ?: ConnectResult.Failed
      } catch (t: Throwable) {
        ConnectResultMapper.mapThrowable(t)
      }

    if (finalResult is ConnectResult.Success) {
      persistJob?.join()
      if (keepOtherLinks && requirePreservedPrimaryInternet) {
        delay(500L)
        val hasPrimaryInternet =
          managedLinks.any { (ssid, link) ->
            ssid != network.ssid && link.network != null && link.hasInternetCapability
          } || findActiveSystemWifiNetwork(excludeSsid = network.ssid) != null
        if (!hasPrimaryInternet) {
          // Hardware dropped the primary internet link to open this internetless Specifier:
          // release the secondary link immediately instead of leaving both networks disconnected.
          managedLinks.remove(network.ssid)?.let { releaseManagedLinkLocked(network.ssid, it) }
          clearProcessBinding()
          publishActiveLinksState()
          activeRequestSsid = null
          return ConnectResult.Failed
        }
      }
      publishActiveLinksState()
      applyCurrentRouteServices(finalResult.network)
    } else {
      managedLinks.remove(network.ssid)?.let { releaseManagedLinkLocked(network.ssid, it) }
      if (!keepOtherLinks) {
        clearProcessBinding()
      }
      publishActiveLinksState()
      activeRequestSsid = null
    }
    return finalResult
  }

  private fun buildSpecifier(network: WiFiNetwork, password: String): WifiNetworkSpecifier {
    val builder = WifiNetworkSpecifier.Builder().setSsid(network.ssid)
    if (network.isHidden) {
      builder.setIsHiddenSsid(true)
    }
    when (network.security) {
      SecurityType.WPA3 -> builder.setWpa3Passphrase(password)
      SecurityType.OWE -> builder.setIsEnhancedOpen(true)
      SecurityType.OPEN -> Unit
      SecurityType.WPA,
      SecurityType.WPA2,
      SecurityType.WPA_WPA2,
      SecurityType.WPA2_WPA3,
      SecurityType.WEP,
      SecurityType.ENTERPRISE,
      SecurityType.WPA3_ENTERPRISE,
      SecurityType.UNKNOWN -> {
        if (password.isNotEmpty()) {
          builder.setWpa2Passphrase(password)
        }
      }
    }
    return builder.build()
  }

  private fun buildSpecifierCallback(
    target: WiFiNetwork,
    password: String,
    persistPassword: Boolean,
    deferred: CompletableDeferred<ConnectResult>,
    keepOtherLinks: Boolean,
    onPersistStarted: (Job) -> Unit,
  ): ConnectivityManager.NetworkCallback {
    val onConnectedUpdate: (Network, NetworkCapabilities?) -> Unit = { net, caps ->
      val link = managedLinks[target.ssid]
      link?.lostDebounceJob?.cancel()
      link?.lostDebounceJob = null
      val info = WifiEventsFlow.extractWifiInfo(caps, wifiManager)
      val prev = link?.snapshot
      val liveBssid = info?.bssid?.takeIf { isValidMac(it) }
      val fallbackBssid = target.bssid.takeIf { isValidMac(it) } ?: prev?.bssid.orEmpty()
      val nextSnap =
        ConnectedSnapshot(
          ssid = WifiEventsFlow.cleanSsid(info?.ssid) ?: target.ssid,
          bssid = liveBssid ?: fallbackBssid,
          rssi = info?.rssi?.takeIf { it in -120..0 } ?: target.rssi,
          frequencyMhz = info?.frequency?.takeIf { it > 0 } ?: target.frequencyMhz,
          securityType = WifiEventsFlow.mapWifiInfoSecurityType(info) ?: target.security,
        )
      if (link != null) {
        link.network = net
        link.snapshot = nextSnap
        link.hasInternetCapability =
          caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
        link.linkSpeedMbps = info?.linkSpeed ?: 0
      }
      if (!keepOtherLinks && managedLinks.size <= 1) {
        try {
          connectivityManager.bindProcessToNetwork(net)
        } catch (_: Exception) {
        }
      } else {
        clearProcessBinding()
      }
      publishActiveLinksState()
      HubVpnService.updateUnderlyingNetworks(appContext, allActiveNetworks())
      if (!deferred.isCompleted) {
        onPersistStarted(
          scope.launch {
            persistConnectionToRoom(target, caps, password, persistPassword)
            applyCurrentRouteServices(net)
          }
        )
        deferred.complete(ConnectResult.Success(net))
      }
    }

    val handleLost: (Network) -> Unit = { net ->
      if (!deferred.isCompleted) {
        deferred.complete(ConnectResult.Failed)
      } else {
        scheduleLinkLostCheck(target.ssid, net)
      }
    }

    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
        override fun onAvailable(net: Network) {
          onConnectedUpdate(net, connectivityManager.getNetworkCapabilities(net))
        }

        override fun onCapabilitiesChanged(net: Network, caps: NetworkCapabilities) {
          onConnectedUpdate(net, caps)
        }

        override fun onUnavailable() {
          deferred.complete(ConnectResult.Failed)
        }

        override fun onLost(net: Network) = handleLost(net)
      }
    } else {
      object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(net: Network) {
          onConnectedUpdate(net, connectivityManager.getNetworkCapabilities(net))
        }

        override fun onCapabilitiesChanged(net: Network, caps: NetworkCapabilities) {
          onConnectedUpdate(net, caps)
        }

        override fun onUnavailable() {
          deferred.complete(ConnectResult.Failed)
        }

        override fun onLost(net: Network) = handleLost(net)
      }
    }
  }

  private fun buildSuggestion(network: WiFiNetwork, password: String): WifiNetworkSuggestion {
    val builder =
      WifiNetworkSuggestion.Builder()
        .setSsid(network.ssid)
        .setPriority(suggestionPriorityCounter.incrementAndGet())
    if (network.isHidden) {
      builder.setIsHiddenSsid(true)
    }
    when (network.security) {
      SecurityType.WPA3 -> builder.setWpa3Passphrase(password)
      SecurityType.OWE -> builder.setIsEnhancedOpen(true)
      SecurityType.OPEN -> Unit
      SecurityType.WPA,
      SecurityType.WPA2,
      SecurityType.WPA_WPA2,
      SecurityType.WPA2_WPA3,
      SecurityType.WEP,
      SecurityType.ENTERPRISE,
      SecurityType.WPA3_ENTERPRISE,
      SecurityType.UNKNOWN -> {
        if (password.isNotEmpty()) {
          builder.setWpa2Passphrase(password)
        }
      }
    }
    return builder.build()
  }

  private fun currentConnectedWifiSsid(): String? {
    val active = findActiveSystemWifiNetwork() ?: return null
    val caps = connectivityManager.getNetworkCapabilities(active) ?: return null
    val info = WifiEventsFlow.extractWifiInfo(caps, wifiManager) ?: return null
    if (!WifiEventsFlow.isWifiInfoConnected(info)) return null
    return WifiEventsFlow.cleanSsid(info.ssid)
  }

  private fun matchesTargetNetwork(target: WiFiNetwork, caps: NetworkCapabilities?): Boolean {
    if (caps == null || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
      return false
    }
    val info = WifiEventsFlow.extractWifiInfo(caps, wifiManager) ?: return false
    if (!WifiEventsFlow.isWifiInfoConnected(info)) return false
    val curSsid = WifiEventsFlow.cleanSsid(info.ssid)
    if (curSsid == target.ssid) return true
    val curBssid = info.bssid?.takeIf { isValidMac(it) } ?: return false
    return isValidMac(target.bssid) && curBssid.equals(target.bssid, ignoreCase = true)
  }

  private fun completeSuggestionConnected(
    target: WiFiNetwork,
    net: Network,
    caps: NetworkCapabilities?,
    password: String,
    persistPassword: Boolean,
    deferred: CompletableDeferred<ConnectResult>,
    keepOtherLinks: Boolean,
    monitorCallback: ConnectivityManager.NetworkCallback? = null,
  ): Job {
    val cb =
      monitorCallback ?: pendingSuggestionCallback ?: object : ConnectivityManager.NetworkCallback() {}
    if (pendingSuggestionCallback === cb) {
      pendingSuggestionCallback = null
    }
    if (!keepOtherLinks) {
      releaseOtherManagedLinksLocked(exceptSsid = target.ssid)
    }
    val link =
      managedLinks.getOrPut(target.ssid) {
        ManagedLink(ssid = target.ssid, callback = cb, isSpecifier = false)
      }
    link.lostDebounceJob?.cancel()
    link.lostDebounceJob = null
    updateLinkSnapshot(target, link, net, caps)
    val job =
      scope.launch {
        persistConnectionToRoom(target, caps, password, persistPassword)
        applyCurrentRouteServices(net)
      }
    deferred.complete(ConnectResult.Success(net))
    return job
  }

  private fun buildSuggestionMonitorCallback(
    target: WiFiNetwork,
    password: String,
    persistPassword: Boolean,
    deferred: CompletableDeferred<ConnectResult>,
    keepOtherLinks: Boolean,
    onPersistStarted: (Job) -> Unit,
  ): ConnectivityManager.NetworkCallback {
    lateinit var selfCallback: ConnectivityManager.NetworkCallback
    val handleUpdate: (Network, NetworkCapabilities?) -> Unit = { net, caps ->
      val info = WifiEventsFlow.extractWifiInfo(caps, wifiManager)
      val ssid = WifiEventsFlow.cleanSsid(info?.ssid)
      val matched = matchesTargetNetwork(target, caps)
      if (!deferred.isCompleted) {
        if (matched) {
          onPersistStarted(
            completeSuggestionConnected(
              target = target,
              net = net,
              caps = caps,
              password = password,
              persistPassword = persistPassword,
              deferred = deferred,
              keepOtherLinks = keepOtherLinks,
              monitorCallback = selfCallback,
            )
          )
        }
      } else {
        val link = managedLinks[target.ssid]
        if (
          link != null &&
            (matched ||
              (link.network == net && ssid == null && WifiEventsFlow.isWifiInfoConnected(info)))
        ) {
          link.lostDebounceJob?.cancel()
          link.lostDebounceJob = null
          updateLinkSnapshot(target, link, net, caps)
        } else if (link != null && link.network == net && ssid != null && ssid != target.ssid) {
          scheduleLinkLostCheck(target.ssid, net)
        }
      }
    }

    val handleLost: (Network) -> Unit = { net ->
      if (deferred.isCompleted && managedLinks[target.ssid]?.network == net) {
        scheduleLinkLostCheck(target.ssid, net)
      }
    }

    selfCallback =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
          override fun onAvailable(net: Network) {
            handleUpdate(net, connectivityManager.getNetworkCapabilities(net))
          }

          override fun onCapabilitiesChanged(net: Network, caps: NetworkCapabilities) {
            handleUpdate(net, caps)
          }

          override fun onLost(net: Network) = handleLost(net)
        }
      } else {
        object : ConnectivityManager.NetworkCallback() {
          override fun onAvailable(net: Network) {
            handleUpdate(net, connectivityManager.getNetworkCapabilities(net))
          }

          override fun onCapabilitiesChanged(net: Network, caps: NetworkCapabilities) {
            handleUpdate(net, caps)
          }

          override fun onLost(net: Network) = handleLost(net)
        }
      }
    return selfCallback
  }

  private fun updateLinkSnapshot(
    target: WiFiNetwork,
    link: ManagedLink,
    net: Network,
    caps: NetworkCapabilities?,
  ) {
    val info = WifiEventsFlow.extractWifiInfo(caps, wifiManager)
    if (!WifiEventsFlow.isWifiInfoConnected(info)) return
    val ssid = WifiEventsFlow.cleanSsid(info?.ssid) ?: target.ssid
    val prev = link.snapshot
    val liveBssid = info?.bssid?.takeIf { isValidMac(it) }
    val fallbackBssid = target.bssid.takeIf { isValidMac(it) } ?: prev?.bssid.orEmpty()
    link.network = net
    link.hasInternetCapability =
      caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
    link.linkSpeedMbps = info?.linkSpeed ?: 0
    link.snapshot =
      ConnectedSnapshot(
        ssid = ssid,
        bssid = liveBssid ?: fallbackBssid,
        rssi = info?.rssi?.takeIf { it in -120..0 } ?: target.rssi,
        frequencyMhz = info?.frequency?.takeIf { it > 0 } ?: target.frequencyMhz,
        securityType = WifiEventsFlow.mapWifiInfoSecurityType(info) ?: target.security,
      )
    publishActiveLinksState()
    HubVpnService.updateUnderlyingNetworks(appContext, allActiveNetworks())
  }

  private suspend fun persistConnectionToRoom(
    target: WiFiNetwork,
    caps: NetworkCapabilities?,
    password: String,
    persistPassword: Boolean,
  ) {
    val cleanSsid = target.ssid.trim().ifEmpty { target.ssid }
    val info: WifiInfo? = WifiEventsFlow.extractWifiInfo(caps, wifiManager)
    val existing =
      savedNetworkDao.getBySsid(cleanSsid)
        ?: savedNetworkDao.getAll().firstOrNull {
          it.ssid.trim() == cleanSsid ||
            (isValidMac(target.bssid) && it.bssid.equals(target.bssid, ignoreCase = true))
        }
    val vaultMatch = settingsDataStore.findInSavedNetworkVault(cleanSsid, target.bssid)

    val resolvedPlainPw =
      when {
        password.isNotEmpty() && target.isSecured -> password
        else ->
          existing?.encryptedPassword?.let { KeystoreCryptoHelper.decrypt(it) }?.takeIf { it.isNotEmpty() }
            ?: vaultMatch?.password?.takeIf { it.isNotEmpty() }
            ?: ""
      }

    val encryptedPw =
      if (target.isSecured && resolvedPlainPw.isNotEmpty()) {
        KeystoreCryptoHelper.encrypt(resolvedPlainPw) ?: existing?.encryptedPassword
      } else if (persistPassword && target.isSecured) {
        existing?.encryptedPassword
      } else {
        existing?.encryptedPassword
      }

    val resolvedBssid =
      info?.bssid?.takeIf { isValidMac(it) }
        ?: target.bssid.takeIf { isValidMac(it) }
        ?: existing?.bssid?.takeIf { isValidMac(it) }
        ?: vaultMatch?.bssid.orEmpty()

    val resolvedSecurity =
      if (target.security != SecurityType.UNKNOWN) {
        target.security
      } else {
        WifiEventsFlow.mapWifiInfoSecurityType(info)
          ?: existing?.securityName?.let { runCatching { SecurityType.valueOf(it) }.getOrNull() }
          ?: SecurityType.UNKNOWN
      }

    val entity =
      SavedNetworkEntity(
        ssid = cleanSsid,
        bssid = resolvedBssid,
        customName = existing?.customName ?: vaultMatch?.customName ?: target.customName,
        securityName = resolvedSecurity.name,
        bandLabel = target.band.label,
        lastConnectedAt = System.currentTimeMillis(),
        encryptedPassword = encryptedPw,
        isHidden = target.isHidden || existing?.isHidden == true || vaultMatch?.isHidden == true,
      )
    savedNetworkDao.upsert(entity)
    settingsDataStore.upsertSavedNetworkVault(
      entity = entity,
      plainPassword = resolvedPlainPw.takeIf { it.isNotEmpty() },
    )
  }

  private fun scheduleLinkLostCheck(ssid: String, lostNetwork: Network) {
    val link = managedLinks[ssid] ?: return
    link.lostDebounceJob?.cancel()
    link.lostDebounceJob =
      scope.launch {
        if (inAppWifiPower && wifiManager.isWifiEnabled) {
          delay(if (link.isSpecifier) 450L else 1_000L)
        }
        val current = managedLinks[ssid] ?: return@launch
        if (current.network != lostNetwork) return@launch

        val stillAliveCaps = connectivityManager.getNetworkCapabilities(lostNetwork)
        if (current.isSpecifier) {
          if (
            inAppWifiPower &&
              wifiManager.isWifiEnabled &&
              stillAliveCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
          ) {
            return@launch
          }
          managedLinks.remove(ssid)?.let { releaseManagedLinkLocked(ssid, it) }
          finishLinkLossCleanup()
          return@launch
        }

        val stillConnectedInfo = WifiEventsFlow.extractWifiInfo(stillAliveCaps, wifiManager)
        if (
          inAppWifiPower &&
            wifiManager.isWifiEnabled &&
            stillAliveCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true &&
            stillAliveCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            WifiEventsFlow.isWifiInfoConnected(stillConnectedInfo)
        ) {
          return@launch
        }

        if (inAppWifiPower && wifiManager.isWifiEnabled) {
          val replacement = findActiveSystemWifiNetwork(targetSsid = ssid)
          if (replacement != null) {
            current.network = replacement
            publishActiveLinksState()
            HubVpnService.updateUnderlyingNetworks(appContext, allActiveNetworks())
            return@launch
          }
        }

        managedLinks.remove(ssid)?.let { releaseManagedLinkLocked(ssid, it) }
        finishLinkLossCleanup()
      }
  }

  suspend fun verifyActiveConnectionHealth() {
    val snapshotEntries = managedLinks.entries.toList()
    if (snapshotEntries.isEmpty()) return
    if (!inAppWifiPower || !wifiManager.isWifiEnabled) {
      unregisterAllCallbacksLocked()
      clearProcessBinding()
      publishActiveLinksState()
      finishLinkLossCleanup()
      return
    }

    var changed = false
    for ((ssid, link) in snapshotEntries) {
      val net = link.network ?: continue
      val caps = connectivityManager.getNetworkCapabilities(net)
      if (link.isSpecifier) {
        if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) continue
        if (link.lostDebounceJob?.isActive != true) {
          managedLinks.remove(ssid)?.let { releaseManagedLinkLocked(ssid, it) }
          changed = true
        }
      } else {
        val info = WifiEventsFlow.extractWifiInfo(caps, wifiManager)
        if (
          caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            WifiEventsFlow.isWifiInfoConnected(info)
        ) {
          continue
        }
        val replacement = findActiveSystemWifiNetwork(targetSsid = ssid)
        if (replacement != null) {
          link.network = replacement
          changed = true
        } else if (link.lostDebounceJob?.isActive != true) {
          managedLinks.remove(ssid)?.let { releaseManagedLinkLocked(ssid, it) }
          changed = true
        }
      }
    }
    if (changed) {
      publishActiveLinksState()
      finishLinkLossCleanup()
    }
  }

  private suspend fun finishLinkLossCleanup() {
    publishActiveLinksState()
    val remaining = allActiveNetworks()
    if (remaining.isEmpty()) {
      clearProcessBinding()
      val dnsKeep =
        inAppWifiPower &&
          wifiManager.isWifiEnabled &&
          settingsDataStore.hideWifiStatusIcon.first() &&
          settingsDataStore.hiddenConnectionRoute.first() == HiddenConnectionRoute.DNS
      if (!dnsKeep) {
        NetworkBalancerService.stop(appContext)
      }
      val adBlockerOn = settingsDataStore.adBlockerEnabled.first()
      if (!isVpnFeatureEnabled() || (!wifiManager.isWifiEnabled && !adBlockerOn)) {
        HubVpnService.stop(appContext)
      } else {
        HubVpnService.updateUnderlyingNetworks(appContext, emptyList())
      }
    } else {
      HubVpnService.updateUnderlyingNetworks(appContext, remaining)
    }
  }

  private fun publishActiveLinksState() {
    val activeList =
      managedLinks.values
        .mapNotNull { link ->
          val net = link.network ?: return@mapNotNull null
          val snap = link.snapshot ?: return@mapNotNull null
          ActiveWifiLink(
            network = net,
            snapshot = snap,
            isSpecifier = link.isSpecifier,
            hasInternetCapability = link.hasInternetCapability,
            linkSpeedMbps = link.linkSpeedMbps,
            connectedAtMs = link.connectedAtMs,
          )
        }
        .sortedBy { it.connectedAtMs }
    _activeLinks.value = activeList
    val primaryPreferred =
      activeList.firstOrNull { it.hasInternetCapability } ?: activeList.lastOrNull()
    _activeNetwork.value = primaryPreferred?.network
    _activeConnectedSnapshot.value = primaryPreferred?.snapshot
  }

  private fun findActiveSystemWifiNetwork(
    targetSsid: String? = null,
    excludeSsid: String? = null,
  ): Network? {
    val active = connectivityManager.activeNetwork
    if (active != null) {
      val activeCaps = connectivityManager.getNetworkCapabilities(active)
      if (
        activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true &&
          activeCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
      ) {
        val info = WifiEventsFlow.extractWifiInfo(activeCaps, wifiManager)
        val clean = WifiEventsFlow.cleanSsid(info?.ssid)
        if (WifiEventsFlow.isWifiInfoConnected(info) && (excludeSsid == null || clean != excludeSsid)) {
          if (targetSsid == null || clean == targetSsid) {
            return active
          }
        }
      }
    }
    @Suppress("DEPRECATION")
    val networks = connectivityManager.allNetworks
    var fallbackWifi: Network? = null
    for (net in networks) {
      val caps = connectivityManager.getNetworkCapabilities(net) ?: continue
      if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) continue
      if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
      val info = WifiEventsFlow.extractWifiInfo(caps, wifiManager)
      if (!WifiEventsFlow.isWifiInfoConnected(info)) continue
      val clean = WifiEventsFlow.cleanSsid(info?.ssid)
      if (excludeSsid != null && clean == excludeSsid) continue
      if (targetSsid == null) return net
      if (clean == targetSsid) return net
      if (fallbackWifi == null) fallbackWifi = net
    }
    return if (targetSsid == null) fallbackWifi else null
  }

  private fun removeSpecificSuggestionLocked(suggestion: WifiNetworkSuggestion?) {
    if (suggestion == null) return
    try {
      wifiManager.removeNetworkSuggestions(listOf(suggestion))
    } catch (_: Exception) {
    }
    if (lastSuggested === suggestion) {
      lastSuggested = null
    }
  }

  private fun removeSuggestionBySsid(ssid: String) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      try {
        val matching = wifiManager.networkSuggestions.filter { it.ssid == ssid }
        if (matching.isNotEmpty()) {
          wifiManager.removeNetworkSuggestions(matching)
        }
      } catch (_: Exception) {
      }
      if (lastSuggested?.ssid == ssid) {
        lastSuggested = null
      }
    }
  }

  private fun unregisterReceiverSafely(receiver: BroadcastReceiver) {
    try {
      appContext.unregisterReceiver(receiver)
    } catch (_: Exception) {
    }
  }

  private fun clearProcessBinding() {
    try {
      connectivityManager.bindProcessToNetwork(null)
    } catch (_: Exception) {
    }
  }

  private fun unregisterPendingSuggestionCallbackLocked() {
    val cb = pendingSuggestionCallback ?: return
    pendingSuggestionCallback = null
    try {
      connectivityManager.unregisterNetworkCallback(cb)
    } catch (_: Exception) {
    }
  }

  private fun releaseManagedLinkLocked(ssid: String, link: ManagedLink) {
    link.lostDebounceJob?.cancel()
    try {
      connectivityManager.unregisterNetworkCallback(link.callback)
    } catch (_: Exception) {
    }
    if (activeRequestSsid == ssid) {
      activeRequestSsid = null
    }
  }

  private fun releaseOtherManagedLinksLocked(exceptSsid: String) {
    val iterator = managedLinks.entries.iterator()
    while (iterator.hasNext()) {
      val (ssid, link) = iterator.next()
      if (ssid != exceptSsid) {
        iterator.remove()
        releaseManagedLinkLocked(ssid, link)
      }
    }
    publishActiveLinksState()
  }

  private fun unregisterAllCallbacksLocked() {
    unregisterPendingSuggestionCallbackLocked()
    val entries = managedLinks.entries.toList()
    managedLinks.clear()
    for ((ssid, link) in entries) {
      releaseManagedLinkLocked(ssid, link)
    }
  }

  private fun isValidMac(bssid: String?): Boolean {
    if (bssid.isNullOrBlank()) return false
    return bssid != "02:00:00:00:00:00" && bssid != "00:00:00:00:00:00"
  }
}
