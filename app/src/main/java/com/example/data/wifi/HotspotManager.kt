package com.example.data.wifi

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.WifiManager
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pGroup
import android.net.wifi.p2p.WifiP2pInfo
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import androidx.core.content.ContextCompat
import com.example.data.preferences.SettingsDataStore
import com.example.domain.model.HotspotErrorType
import com.example.domain.model.HotspotSecurityType
import com.example.domain.model.HotspotState
import com.example.service.HotspotForegroundService
import com.example.util.PermissionHelper
import java.net.Inet4Address
import java.net.NetworkInterface
import kotlin.coroutines.resume
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

class HotspotManager(
  private val appContext: Context,
  private val settingsDataStore: SettingsDataStore,
) {
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private val wifiManager = appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
  private val wifiP2pManager =
    appContext.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
  private val p2pThread = HandlerThread("WiFiHubHotspotP2p").apply { start() }
  private val p2pHandler = Handler(p2pThread.looper)
  private val mutex = Mutex()
  private val proxyServer = HotspotProxyServer(appContext)

  private val _state = MutableStateFlow(HotspotState())
  val state: StateFlow<HotspotState> = _state.asStateFlow()

  @Volatile private var p2pChannel: WifiP2pManager.Channel? = null
  @Volatile private var receiverRegistered = false
  @Volatile private var intentionalActive = false

  private val p2pStateReceiver =
    object : BroadcastReceiver() {
      override fun onReceive(context: Context?, intent: Intent?) {
        when (intent?.action) {
          WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION -> {
            val p2pState =
              intent.getIntExtra(
                WifiP2pManager.EXTRA_WIFI_STATE,
                WifiP2pManager.WIFI_P2P_STATE_DISABLED,
              )
            if (p2pState != WifiP2pManager.WIFI_P2P_STATE_ENABLED && intentionalActive) {
              intentionalActive = false
              proxyServer.stop()
              HotspotForegroundService.stop(appContext)
              _state.value =
                _state.value.copy(
                  isActive = false,
                  isStarting = false,
                  activeSsid = null,
                  activePassword = null,
                  proxyHost = null,
                  proxyPort = 0,
                )
            }
          }
          WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION -> {
            if (!intentionalActive) return
            val group =
              if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(WifiP2pManager.EXTRA_WIFI_P2P_GROUP, WifiP2pGroup::class.java)
              } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(WifiP2pManager.EXTRA_WIFI_P2P_GROUP)
              }
            if (group != null && group.isGroupOwner) {
              val groupName = group.networkName?.takeIf { it.isNotBlank() }
              val groupPass = group.passphrase?.takeIf { it.isNotBlank() }
              val curPort = proxyServer.listeningPort
              val hostIp = resolveGroupOwnerHostIp(group.`interface`)
              if (groupName != null) {
                _state.value =
                  _state.value.copy(
                    isActive = true,
                    isStarting = false,
                    activeSsid = groupName,
                    activeSecurityType = HotspotSecurityType.PASSWORD,
                    activePassword = groupPass ?: _state.value.password,
                    proxyHost = hostIp,
                    proxyPort = curPort,
                    errorType = null,
                  )
              }
            }
          }
        }
      }
    }

  init {
    scope.launch {
      val ssid = settingsDataStore.hotspotSsid.first()
      val security = settingsDataStore.hotspotSecurityType.first()
      val password = settingsDataStore.hotspotPassword.first()
      _state.value =
        _state.value.copy(
          ssid = ssid,
          securityType = security,
          password = password,
        )
    }
  }

  fun clearError() {
    if (_state.value.errorType != null) {
      _state.value = _state.value.copy(errorType = null)
    }
  }

  fun toggleHotspot(enable: Boolean) {
    scope.launch {
      if (enable) {
        startHotspotLocked()
      } else {
        stopHotspotLocked()
      }
    }
  }

  fun toggleHotspotWithConfig(
    enable: Boolean,
    ssid: String,
    securityType: HotspotSecurityType,
    password: String,
  ) {
    scope.launch {
      if (!enable) {
        stopHotspotLocked()
        return@launch
      }
      val trimmedSsid = ssid.trim()
      val validationError = validateConfig(trimmedSsid, securityType, password)
      if (validationError != null) {
        _state.value =
          _state.value.copy(
            isActive = false,
            isStarting = false,
            errorType = validationError,
          )
        return@launch
      }
      settingsDataStore.saveHotspotConfig(trimmedSsid, securityType, password)
      _state.value =
        _state.value.copy(
          ssid = trimmedSsid,
          securityType = securityType,
          password = password,
          errorType = null,
        )
      startHotspotLocked()
    }
  }

  fun saveAndApplyConfig(
    ssid: String,
    securityType: HotspotSecurityType,
    password: String,
  ) {
    scope.launch {
      val trimmedSsid = ssid.trim()
      val validationError = validateConfig(trimmedSsid, securityType, password)
      if (validationError != null) {
        _state.value = _state.value.copy(errorType = validationError, configSavedNotice = false)
        return@launch
      }

      settingsDataStore.saveHotspotConfig(trimmedSsid, securityType, password)
      val wasActive = _state.value.isActive || _state.value.isStarting
      _state.value =
        _state.value.copy(
          ssid = trimmedSsid,
          securityType = securityType,
          password = password,
          errorType = null,
          configSavedNotice = true,
        )

      if (wasActive) {
        stopHotspotLocked()
        delay(350L)
        startHotspotLocked()
      }

      delay(1_800L)
      if (_state.value.configSavedNotice) {
        _state.value = _state.value.copy(configSavedNotice = false)
      }
    }
  }

  @SuppressLint("MissingPermission")
  private suspend fun startHotspotLocked() {
    mutex.withLock {
      if (_state.value.isActive || _state.value.isStarting) return

      if (!PermissionHelper.hasHotspotPermissions(appContext)) {
        _state.value =
          _state.value.copy(
            isActive = false,
            isStarting = false,
            errorType = HotspotErrorType.PERMISSION_REQUIRED,
          )
        return
      }

      val currentSsid = _state.value.ssid.trim()
      val currentSecurity = _state.value.securityType
      val currentPassword = _state.value.password
      val validationError = validateConfig(currentSsid, currentSecurity, currentPassword)
      if (validationError != null) {
        _state.value =
          _state.value.copy(
            isActive = false,
            isStarting = false,
            errorType = validationError,
          )
        return
      }

      val p2p = wifiP2pManager
      if (p2p == null || !wifiManager.isWifiEnabled) {
        _state.value =
          _state.value.copy(
            isActive = false,
            isStarting = false,
            errorType = HotspotErrorType.FAILED,
          )
        return
      }

      val channel = ensureChannel(p2p)
      if (channel == null) {
        _state.value =
          _state.value.copy(
            isActive = false,
            isStarting = false,
            errorType = HotspotErrorType.FAILED,
          )
        return
      }

      ensureReceiverRegistered()
      _state.value = _state.value.copy(isStarting = true, errorType = null)

      awaitCancelConnect(p2p, channel)
      awaitRemoveGroup(p2p, channel)
      delay(250L)

      val broadcastSsid = formatP2pNetworkName(currentSsid)
      val createOutcome =
        createGroupWithFallback(
          p2p = p2p,
          channel = channel,
          broadcastSsid = broadcastSsid,
          passphrase = currentPassword,
        )

      if (!createOutcome.success) {
        intentionalActive = false
        proxyServer.stop()
        HotspotForegroundService.stop(appContext)
        val mappedError =
          when (createOutcome.reason) {
            WifiP2pManager.BUSY -> HotspotErrorType.INCOMPATIBLE_MODE
            WifiP2pManager.P2P_UNSUPPORTED -> HotspotErrorType.TETHERING_DISALLOWED
            else -> HotspotErrorType.FAILED
          }
        _state.value =
          _state.value.copy(
            isActive = false,
            isStarting = false,
            activeSsid = null,
            activePassword = null,
            proxyHost = null,
            proxyPort = 0,
            errorType = mappedError,
          )
        return
      }

      intentionalActive = true
      val group = pollGroupInfo(p2p, channel)
      val connInfo = requestConnectionInfo(p2p, channel)
      val liveSsid = group?.networkName?.takeIf { it.isNotBlank() } ?: broadcastSsid
      val livePass = group?.passphrase?.takeIf { it.isNotBlank() } ?: currentPassword

      val proxyPort = proxyServer.start()
      val hostIp =
        connInfo?.groupOwnerAddress?.hostAddress?.takeIf { it.isNotBlank() }
          ?: resolveGroupOwnerHostIp(group?.`interface`)

      if (proxyPort > 0) {
        HotspotForegroundService.start(appContext, liveSsid, hostIp, proxyPort)
      }

      _state.value =
        _state.value.copy(
          isActive = true,
          isStarting = false,
          activeSsid = liveSsid,
          activeSecurityType = HotspotSecurityType.PASSWORD,
          activePassword = livePass,
          proxyHost = hostIp,
          proxyPort = proxyPort,
          errorType = null,
        )
    }
  }

  @SuppressLint("MissingPermission")
  private suspend fun createGroupWithFallback(
    p2p: WifiP2pManager,
    channel: WifiP2pManager.Channel,
    broadcastSsid: String,
    passphrase: String,
  ): ActionOutcome {
    val primaryConfig = buildP2pConfig(broadcastSsid, passphrase, WifiP2pConfig.GROUP_OWNER_BAND_AUTO)
    if (primaryConfig != null) {
      val firstOutcome = awaitCreateGroup(p2p, channel, primaryConfig)
      if (firstOutcome.success) return firstOutcome
    }

    // Retry cleanly on 2.4 GHz band after resetting P2P state (handles STA 5GHz concurrency)
    awaitCancelConnect(p2p, channel)
    awaitRemoveGroup(p2p, channel)
    delay(350L)

    val fallback24Config =
      buildP2pConfig(broadcastSsid, passphrase, WifiP2pConfig.GROUP_OWNER_BAND_2GHZ)
        ?: return ActionOutcome(false, WifiP2pManager.ERROR)
    val secondOutcome = awaitCreateGroup(p2p, channel, fallback24Config)
    if (secondOutcome.success) return secondOutcome

    // Retry cleanly on 5 GHz band strictly keeping the user's custom SSID and password
    awaitCancelConnect(p2p, channel)
    awaitRemoveGroup(p2p, channel)
    delay(350L)

    val fallback5Config =
      buildP2pConfig(broadcastSsid, passphrase, WifiP2pConfig.GROUP_OWNER_BAND_5GHZ)
        ?: return secondOutcome
    return awaitCreateGroup(p2p, channel, fallback5Config)
  }

  private fun buildP2pConfig(
    broadcastSsid: String,
    passphrase: String,
    band: Int,
  ): WifiP2pConfig? =
    try {
      WifiP2pConfig.Builder()
        .setNetworkName(broadcastSsid)
        .setPassphrase(passphrase)
        .enablePersistentMode(false)
        .setGroupOperatingBand(band)
        .build()
    } catch (_: Throwable) {
      null
    }

  @SuppressLint("MissingPermission")
  private suspend fun stopHotspotLocked() {
    mutex.withLock {
      intentionalActive = false
      proxyServer.stop()
      HotspotForegroundService.stop(appContext)
      val p2p = wifiP2pManager
      val channel = p2pChannel ?: p2p?.let { ensureChannel(it) }
      if (p2p != null && channel != null) {
        awaitCancelConnect(p2p, channel)
        awaitRemoveGroup(p2p, channel)
      }
      _state.value =
        _state.value.copy(
          isActive = false,
          isStarting = false,
          activeSsid = null,
          activePassword = null,
          proxyHost = null,
          proxyPort = 0,
        )
    }
  }



  private fun ensureChannel(p2p: WifiP2pManager): WifiP2pManager.Channel? {
    p2pChannel?.let { return it }
    val created =
      runCatching {
          p2p.initialize(appContext, p2pHandler.looper) {
            p2pChannel = null
          }
        }
        .getOrNull()
    p2pChannel = created
    return created
  }

  private fun ensureReceiverRegistered() {
    if (receiverRegistered) return
    receiverRegistered = true
    val filter =
      IntentFilter().apply {
        addAction(WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION)
        addAction(WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION)
      }
    runCatching {
      ContextCompat.registerReceiver(appContext, p2pStateReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
    }
  }

  private data class ActionOutcome(val success: Boolean, val reason: Int = -1)

  @SuppressLint("MissingPermission")
  private suspend fun awaitCreateGroup(
    p2p: WifiP2pManager,
    channel: WifiP2pManager.Channel,
    config: WifiP2pConfig,
  ): ActionOutcome =
    withTimeoutOrNull(8_000L) {
      suspendCancellableCoroutine { cont ->
        try {
          p2p.createGroup(
            channel,
            config,
            object : WifiP2pManager.ActionListener {
              override fun onSuccess() {
                if (cont.isActive) cont.resume(ActionOutcome(true))
              }

              override fun onFailure(reason: Int) {
                if (cont.isActive) cont.resume(ActionOutcome(false, reason))
              }
            },
          )
        } catch (_: Throwable) {
          if (cont.isActive) cont.resume(ActionOutcome(false, WifiP2pManager.ERROR))
        }
      }
    } ?: ActionOutcome(false, WifiP2pManager.ERROR)



  @SuppressLint("MissingPermission")
  private suspend fun awaitCancelConnect(
    p2p: WifiP2pManager,
    channel: WifiP2pManager.Channel,
  ) {
    withTimeoutOrNull(600L) {
      suspendCancellableCoroutine<Unit> { cont ->
        try {
          p2p.cancelConnect(
            channel,
            object : WifiP2pManager.ActionListener {
              override fun onSuccess() {
                if (cont.isActive) cont.resume(Unit)
              }

              override fun onFailure(reason: Int) {
                if (cont.isActive) cont.resume(Unit)
              }
            },
          )
        } catch (_: Throwable) {
          if (cont.isActive) cont.resume(Unit)
        }
      }
    }
  }

  @SuppressLint("MissingPermission")
  private suspend fun awaitRemoveGroup(
    p2p: WifiP2pManager,
    channel: WifiP2pManager.Channel,
  ) {
    withTimeoutOrNull(1_200L) {
      suspendCancellableCoroutine<Unit> { cont ->
        try {
          p2p.removeGroup(
            channel,
            object : WifiP2pManager.ActionListener {
              override fun onSuccess() {
                if (cont.isActive) cont.resume(Unit)
              }

              override fun onFailure(reason: Int) {
                if (cont.isActive) cont.resume(Unit)
              }
            },
          )
        } catch (_: Throwable) {
          if (cont.isActive) cont.resume(Unit)
        }
      }
    }
  }

  @SuppressLint("MissingPermission")
  private suspend fun pollGroupInfo(
    p2p: WifiP2pManager,
    channel: WifiP2pManager.Channel,
  ): WifiP2pGroup? {
    repeat(6) { attempt ->
      val group =
        withTimeoutOrNull(600L) {
          suspendCancellableCoroutine<WifiP2pGroup?> { cont ->
            try {
              p2p.requestGroupInfo(channel) { info ->
                if (cont.isActive) cont.resume(info)
              }
            } catch (_: Throwable) {
              if (cont.isActive) cont.resume(null)
            }
          }
        }
      if (group != null && !group.networkName.isNullOrBlank()) {
        return group
      }
      if (attempt < 5) delay(180L)
    }
    return null
  }

  @SuppressLint("MissingPermission")
  private suspend fun requestConnectionInfo(
    p2p: WifiP2pManager,
    channel: WifiP2pManager.Channel,
  ): WifiP2pInfo? =
    withTimeoutOrNull(800L) {
      suspendCancellableCoroutine { cont ->
        try {
          p2p.requestConnectionInfo(channel) { info ->
            if (cont.isActive) cont.resume(info)
          }
        } catch (_: Throwable) {
          if (cont.isActive) cont.resume(null)
        }
      }
    }

  private fun resolveGroupOwnerHostIp(interfaceName: String?): String {
    runCatching {
      val ifaces = NetworkInterface.getNetworkInterfaces() ?: return DEFAULT_P2P_HOST_IP
      while (ifaces.hasMoreElements()) {
        val iface = ifaces.nextElement()
        val name = iface.name.orEmpty()
        val match =
          if (!interfaceName.isNullOrBlank()) name == interfaceName
          else name.startsWith("p2p")
        if (!match) continue
        val addrs = iface.inetAddresses
        while (addrs.hasMoreElements()) {
          val addr = addrs.nextElement()
          if (addr is Inet4Address && !addr.isLoopbackAddress) {
            return addr.hostAddress ?: DEFAULT_P2P_HOST_IP
          }
        }
      }
    }
    return DEFAULT_P2P_HOST_IP
  }

  companion object {
    private const val P2P_PREFIX = "DIRECT-WH-"
    private const val DEFAULT_P2P_HOST_IP = "192.168.49.1"
    private val P2P_VALID_REGEX = Regex("^DIRECT-[A-Za-z0-9]{2}-.+")

    /**
     * Produces a strict ASCII-safe P2P SSID (`DIRECT-WH-...`, max 32 bytes) without spaces or
     * special characters that cause Xiaomi/Android wpa_supplicant drivers to reject createGroup().
     */
    fun formatP2pNetworkName(userSsid: String): String {
      val clean = userSsid.trim()
      val sanitized =
        if (P2P_VALID_REGEX.matches(clean)) {
          val prefix = clean.substring(0, 10)
          val rest = sanitizeAsciiToken(clean.substring(10)).ifEmpty { "Hub" }
          "$prefix$rest"
        } else {
          val suffix = sanitizeAsciiToken(clean).ifEmpty { "WiFiHub" }
          "$P2P_PREFIX$suffix"
        }
      return truncateUtf8ToBytes(sanitized, maxBytes = 32)
    }

    private fun sanitizeAsciiToken(input: String): String {
      val sb = StringBuilder(input.length)
      var prevDash = false
      for (ch in input) {
        when {
          ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' -> {
            sb.append(ch)
            prevDash = false
          }
          ch == '-' || ch == '_' || ch == ' ' -> {
            if (!prevDash && sb.isNotEmpty()) {
              sb.append('-')
              prevDash = true
            }
          }
        }
      }
      return sb.toString().trim('-')
    }

    private fun truncateUtf8ToBytes(input: String, maxBytes: Int): String {
      val fullBytes = input.toByteArray(Charsets.UTF_8)
      if (fullBytes.size <= maxBytes) return input
      val sb = StringBuilder()
      var used = 0
      for (ch in input) {
        val charBytes = ch.toString().toByteArray(Charsets.UTF_8).size
        if (used + charBytes > maxBytes) break
        sb.append(ch)
        used += charBytes
      }
      return sb.toString()
    }

    fun validateConfig(
      ssid: String,
      securityType: HotspotSecurityType,
      password: String,
    ): HotspotErrorType? {
      val cleanSsid = ssid.trim()
      val utf8Bytes = cleanSsid.toByteArray(Charsets.UTF_8).size
      if (cleanSsid.isEmpty() || utf8Bytes > 32) {
        return HotspotErrorType.SSID_REQUIRED
      }
      if (securityType == HotspotSecurityType.OPEN) {
        return HotspotErrorType.OPEN_REQUIRES_PASSWORD
      }
      val validAscii = password.all { it.code in 0x20..0x7E }
      if (!validAscii || password.length !in 8..63) {
        return HotspotErrorType.PASSWORD_TOO_SHORT
      }
      return null
    }
  }
}
