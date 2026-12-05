package com.example.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.example.MainActivity
import com.example.R
import com.example.WiFiHubApplication
import com.example.data.wifi.WifiEventsFlow
import com.example.domain.model.HiddenConnectionRoute
import com.example.domain.model.NetworkMetrics
import java.net.Inet4Address
import java.net.Inet6Address
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class HubVpnService : VpnService() {

  private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private var tunInterface: ParcelFileDescriptor? = null
  private var forwarder: TunnelForwarder? = null
  private var dnsFilter: DnsFilter? = null
  private val trafficBalancer = TrafficBalancer()
  private var observationJob: Job? = null
  private var underlyingNetworkCallback: ConnectivityManager.NetworkCallback? = null
  @Volatile private var liveUnderlyingNetworks: List<Network> = emptyList()
  @Volatile private var currentTunOctet: Int = 10
  @Volatile private var currentTunIpv6Enabled: Boolean = false
  @Volatile private var isStopping = false

  override fun onCreate() {
    super.onCreate()
    activeInstance = this
    ensureNotificationChannel()
    startForegroundCompat()
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    val app = application as WiFiHubApplication
    val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    when (intent?.action) {
      ACTION_STOP -> {
        stopFromController()
        return START_NOT_STICKY
      }
      ACTION_ROTATE_IDENTITY -> {
        rotateIdentityFromController()
        return START_NOT_STICKY
      }
      ACTION_UPDATE_UNDERLYING -> {
        val network: Network? =
          if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(EXTRA_UNDERLYING_NETWORK, Network::class.java)
          } else {
            @Suppress("DEPRECATION") intent.getParcelableExtra(EXTRA_UNDERLYING_NETWORK)
          }
        val merged = mergeResolvedNetworks(cm, app, listOfNotNull(network))
        applyUnderlyingNetworks(merged)
        return START_NOT_STICKY
      }
      else -> {
        isStopping = false
        if (VpnService.prepare(this) != null || !startForegroundCompat()) {
          stopFromController()
          return START_NOT_STICKY
        }
        val explicitNetwork: Network? =
          if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent?.getParcelableExtra(EXTRA_UNDERLYING_NETWORK, Network::class.java)
          } else {
            @Suppress("DEPRECATION") intent?.getParcelableExtra(EXTRA_UNDERLYING_NETWORK)
          }
        serviceScope.launch {
          val adBlockerOn = app.container.settingsDataStore.adBlockerEnabled.first()
          val hideIcon = app.container.settingsDataStore.hideWifiStatusIcon.first()
          val hiddenRoute = app.container.settingsDataStore.hiddenConnectionRoute.first()
          val vpnNeeded =
            adBlockerOn ||
              (hideIcon &&
                (hiddenRoute == HiddenConnectionRoute.VPN ||
                  hiddenRoute == HiddenConnectionRoute.DNS))
          if (!vpnNeeded || isStopping) {
            stopFromController()
            return@launch
          }
          if (adBlockerOn) {
            app.container.blocklistRepository.ensureLoaded()
          }
          val octet = app.container.settingsDataStore.tunnelVirtualOctet.first()
          val fastestDns = app.container.settingsDataStore.fastestDns.first()
          val underlyingList = mergeResolvedNetworks(cm, app, listOfNotNull(explicitNetwork))
          startTunnel(octet, underlyingList, adBlockerOn = adBlockerOn, fastestDns = fastestDns)
          registerUnderlyingNetworkCallback(cm, app)
          observePreferences(app)
        }
        return START_NOT_STICKY
      }
    }
  }

  private fun startForegroundCompat(): Boolean {
    val notification = buildNotification()
    return try {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
        startForeground(
          NOTIFICATION_ID,
          notification,
          ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
        )
      } else {
        startForeground(NOTIFICATION_ID, notification)
      }
      true
    } catch (_: Exception) {
      false
    }
  }

  private fun rotateIdentityFromController() {
    if (isStopping) return
    val app = application as WiFiHubApplication
    serviceScope.launch {
      val adBlockerOn = app.container.settingsDataStore.adBlockerEnabled.first()
      val hideIcon = app.container.settingsDataStore.hideWifiStatusIcon.first()
      val hiddenRoute = app.container.settingsDataStore.hiddenConnectionRoute.first()
      val vpnNeeded =
        adBlockerOn ||
          (hideIcon &&
            (hiddenRoute == HiddenConnectionRoute.VPN ||
              hiddenRoute == HiddenConnectionRoute.DNS))
      if (!vpnNeeded || isStopping) {
        stopFromController()
        return@launch
      }
      val octet = app.container.settingsDataStore.tunnelVirtualOctet.first()
      val fastestDns = app.container.settingsDataStore.fastestDns.first()
      val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
      val underlying = mergeResolvedNetworks(cm, app)
      restartTunnelWithOctet(octet, underlying, adBlockerOn = adBlockerOn, fastestDns = fastestDns)
    }
  }

  @Synchronized
  private fun stopFromController() {
    isStopping = true
    unregisterUnderlyingNetworkCallback()
    observationJob?.cancel()
    observationJob = null
    stopTunnel()
    try {
      ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
    } catch (_: Exception) {
    }
    stopSelf()
  }

  override fun onRevoke() {
    val app = application as WiFiHubApplication
    serviceScope.launch {
      app.container.settingsDataStore.setVpnConsentRequested(false)
      app.container.settingsDataStore.setAdBlockerEnabled(false)
      val route = app.container.settingsDataStore.hiddenConnectionRoute.first()
      if (route == HiddenConnectionRoute.VPN || route == HiddenConnectionRoute.DNS) {
        app.container.settingsDataStore.setHiddenConnectionRoute(HiddenConnectionRoute.NONE)
        com.example.service.NetworkBalancerService.hideDnsStatusBarNotification(this@HubVpnService)
      }
    }
    stopFromController()
    super.onRevoke()
  }

  override fun onDestroy() {
    if (activeInstance === this) {
      activeInstance = null
    }
    isStopping = true
    unregisterUnderlyingNetworkCallback()
    observationJob?.cancel()
    observationJob = null
    stopTunnel()
    try {
      ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
    } catch (_: Exception) {
    }
    serviceScope.cancel()
    super.onDestroy()
  }

  fun updateMetrics(metrics: NetworkMetrics) {
    trafficBalancer.updateMetrics(metrics)
    dnsFilter?.upstreamDns = metrics.fastestDns
  }

  fun updateLinkMetrics(networkHandle: Long, linkSpeedMbps: Int, rssi: Int, rttMs: Long) {
    trafficBalancer.recordNetworkMetrics(networkHandle, linkSpeedMbps, rssi, rttMs)
  }

  private fun isUsableUnderlyingNetwork(
    cm: ConnectivityManager,
    network: Network?,
    allowLocalSpecifierWifi: Boolean,
  ): Boolean {
    if (network == null) return false
    val caps = cm.getNetworkCapabilities(network) ?: return false
    if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return false
    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return true
    return allowLocalSpecifierWifi && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
  }

  private fun mergeResolvedNetworks(
    cm: ConnectivityManager,
    app: WiFiHubApplication,
    extra: List<Network> = emptyList(),
  ): List<Network> {
    val appLinks = app.container.connectionManager.activeLinks.value
    val appManagedNets = app.container.connectionManager.allActiveNetworks()
    val systemWifiNets = WifiEventsFlow.findAllLiveWifiNetworks(cm).map { it.first }
    val seen = LinkedHashSet<Network>()

    fun addIfUsable(net: Network?, allowSpecifier: Boolean) {
      if (net == null || net in seen) return
      if (isUsableUnderlyingNetwork(cm, net, allowLocalSpecifierWifi = allowSpecifier)) {
        seen.add(net)
      }
    }

    for (net in extra) {
      val allowSpec = appLinks.any { it.network == net }
      addIfUsable(net, allowSpec || true)
    }
    for (link in appLinks) {
      addIfUsable(link.network, allowSpecifier = true)
    }
    for (net in appManagedNets) {
      addIfUsable(net, allowSpecifier = true)
    }
    for (net in systemWifiNets) {
      addIfUsable(net, allowSpecifier = true)
    }
    if (seen.isEmpty()) {
      WifiEventsFlow.findBestUnderlyingInternetNetwork(cm)?.let { seen.add(it) }
    }
    return seen.toList()
  }

  fun getAllUnderlyingNetworks(): List<Network> {
    val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    val app = application as? WiFiHubApplication
    if (app != null) {
      val merged = mergeResolvedNetworks(cm, app, liveUnderlyingNetworks)
      if (merged.isNotEmpty()) {
        liveUnderlyingNetworks = merged
        return merged
      }
    }
    val cached =
      liveUnderlyingNetworks.filter {
        isUsableUnderlyingNetwork(cm, it, allowLocalSpecifierWifi = true)
      }
    if (cached.isNotEmpty()) return cached
    return WifiEventsFlow.findAllLiveWifiNetworks(cm).map { it.first }.ifEmpty {
      listOfNotNull(WifiEventsFlow.findBestUnderlyingInternetNetwork(cm))
    }
  }

  fun getBestUnderlyingNetwork(): Network? = getAllUnderlyingNetworks().firstOrNull()

  fun selectNetworkForFlow(flowHash: Int): Network? {
    val networks = getAllUnderlyingNetworks()
    if (networks.isEmpty()) return null
    val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    val app = application as? WiFiHubApplication
    val activeLinksByNet =
      app?.container?.connectionManager?.activeLinks?.value?.associateBy { it.network } ?: emptyMap()

    val candidates =
      networks.map { net ->
        val caps = cm.getNetworkCapabilities(net)
        val linkInfo = activeLinksByNet[net]
        val wifiInfo =
          if (linkInfo == null) WifiEventsFlow.extractWifiInfo(caps, applicationContext.getSystemService(Context.WIFI_SERVICE) as android.net.wifi.WifiManager)
          else null
        TrafficBalancer.LinkCandidate(
          network = net,
          linkSpeedMbps = linkInfo?.linkSpeedMbps ?: wifiInfo?.linkSpeed ?: 0,
          rssi = linkInfo?.snapshot?.rssi ?: wifiInfo?.rssi ?: -65,
          rttMs = linkInfo?.rttMs ?: 20L,
          hasInternetCapability =
            linkInfo?.hasInternetCapability
              ?: (caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true),
        )
      }
    return trafficBalancer.selectNetworkForFlow(flowHash, candidates)
  }

  fun releaseFlowNetwork(network: Network?) {
    trafficBalancer.releaseFlowNetwork(network)
  }

  fun reportConnectFailure(network: Network?) {
    trafficBalancer.reportConnectFailure(network)
  }

  private fun registerUnderlyingNetworkCallback(cm: ConnectivityManager, app: WiFiHubApplication) {
    if (underlyingNetworkCallback != null) return
    val request =
      NetworkRequest.Builder()
        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        .build()
    val callback =
      object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
          refreshUnderlyingFromSystem(cm, app)
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
          refreshUnderlyingFromSystem(cm, app)
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
          refreshUnderlyingFromSystem(cm, app)
        }

        override fun onLost(network: Network) {
          refreshUnderlyingFromSystem(cm, app)
        }
      }
    underlyingNetworkCallback = callback
    try {
      cm.registerNetworkCallback(request, callback)
    } catch (_: Exception) {
      underlyingNetworkCallback = null
    }
  }

  private fun unregisterUnderlyingNetworkCallback() {
    val cb = underlyingNetworkCallback ?: return
    underlyingNetworkCallback = null
    try {
      val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
      cm.unregisterNetworkCallback(cb)
    } catch (_: Exception) {
    }
  }

  private fun refreshUnderlyingFromSystem(cm: ConnectivityManager, app: WiFiHubApplication) {
    if (isStopping || tunInterface == null) return
    val merged = mergeResolvedNetworks(cm, app)
    applyUnderlyingNetworks(merged)
    val shouldEnableIpv6 = merged.any { hasIpv6Connectivity(cm, it) }
    if (merged.isNotEmpty() && shouldEnableIpv6 != currentTunIpv6Enabled) {
      val filter = dnsFilter ?: return
      restartTunnelWithOctet(
        newOctet = currentTunOctet,
        underlyingNetworks = merged,
        adBlockerOn = filter.adBlockingEnabled,
        fastestDns = filter.upstreamDns,
      )
    }
  }

  private fun observePreferences(app: WiFiHubApplication) {
    if (observationJob != null) return
    observationJob =
      serviceScope.launch {
        launch {
          combine(
              app.container.settingsDataStore.adBlockerEnabled,
              app.container.settingsDataStore.hideWifiStatusIcon,
              app.container.settingsDataStore.hiddenConnectionRoute,
            ) { adBlockerOn, hideIcon, hiddenRoute ->
              val vpnOn =
                adBlockerOn ||
                  (hideIcon &&
                    (hiddenRoute == HiddenConnectionRoute.VPN ||
                      hiddenRoute == HiddenConnectionRoute.DNS))
              adBlockerOn to vpnOn
            }
            .collect { (adBlockerOn, vpnNeeded) ->
              if (adBlockerOn) {
                app.container.blocklistRepository.ensureLoaded()
              }
              dnsFilter?.adBlockingEnabled = adBlockerOn
              if (!vpnNeeded) {
                stopFromController()
              }
            }
        }
        launch {
          app.container.settingsDataStore.fastestDns.collect { dns ->
            dnsFilter?.upstreamDns = dns
          }
        }
        launch {
          var prevNetworks = emptySet<Network>()
          app.container.connectionManager.activeLinks.collect { links ->
            if (tunInterface != null && !isStopping) {
              val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
              val resolved = mergeResolvedNetworks(cm, app, links.map { it.network })
              val nextSet = resolved.toSet()
              val anyDropped = prevNetworks.any { it !in nextSet }
              prevNetworks = nextSet
              applyUnderlyingNetworks(resolved)
              // Only reset active sockets if a previously used interface actually dropped;
              // adding a 2nd Wi-Fi link in Multi-Wi-Fi mode must NOT disrupt existing connections.
              if (anyDropped && resolved.isNotEmpty()) {
                forwarder?.resetSessions()
              }
            }
          }
        }
      }
  }

  private fun applyUnderlyingNetworks(networks: List<Network>) {
    liveUnderlyingNetworks = networks
    val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    val internetNets =
      networks.filter {
        cm.getNetworkCapabilities(it)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
      }
    try {
      // Pass only NET_CAPABILITY_INTERNET links to setUnderlyingNetworks so local
      // WifiNetworkSpecifier interfaces never cause Android to flag tun0 as "No Internet".
      setUnderlyingNetworks(if (internetNets.isNotEmpty()) internetNets.toTypedArray() else null)
    } catch (_: Exception) {
    }
    dnsFilter?.dhcpDnsServers = networks.flatMap { extractDhcpDns(cm, it) }.distinct()
    dnsFilter?.ipv6Enabled = networks.any { hasIpv6Connectivity(cm, it) }
  }

  private fun extractDhcpDns(cm: ConnectivityManager, network: Network?): List<String> {
    if (network == null) return emptyList()
    return try {
      val lp = cm.getLinkProperties(network) ?: return emptyList()
      lp.dnsServers.filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }.distinct()
    } catch (_: Exception) {
      emptyList()
    }
  }

  private fun hasIpv6Connectivity(cm: ConnectivityManager, network: Network?): Boolean {
    if (network == null) return false
    return try {
      val lp = cm.getLinkProperties(network) ?: return false
      val hasGlobalIpv6Address =
        lp.linkAddresses.any { linkAddr ->
          val addr = linkAddr.address
          addr is Inet6Address && !addr.isLinkLocalAddress && !addr.isLoopbackAddress
        }
      val hasDefaultIpv6Route =
        lp.routes.any { route ->
          route.isDefaultRoute && route.destination.address is Inet6Address
        }
      hasGlobalIpv6Address || hasDefaultIpv6Route
    } catch (_: Exception) {
      false
    }
  }

  @Synchronized
  private fun startTunnel(
    virtualOctet: Int,
    underlyingNetworks: List<Network>,
    adBlockerOn: Boolean,
    fastestDns: String,
  ) {
    if (isStopping) return
    if (tunInterface != null) {
      dnsFilter?.adBlockingEnabled = adBlockerOn
      applyUnderlyingNetworks(underlyingNetworks)
      return
    }
    val app = application as WiFiHubApplication
    val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    val ipv6Available = underlyingNetworks.any { hasIpv6Connectivity(cm, it) }
    val localDns =
      DnsFilter(app.container.blocklistRepository) { sock -> protectAndBind(sock) }
    localDns.adBlockingEnabled = adBlockerOn
    localDns.upstreamDns = fastestDns
    localDns.dhcpDnsServers = underlyingNetworks.flatMap { extractDhcpDns(cm, it) }.distinct()
    localDns.ipv6Enabled = ipv6Available
    dnsFilter = localDns
    liveUnderlyingNetworks = underlyingNetworks

    val safeOctet = virtualOctet.coerceIn(10, 240)
    currentTunOctet = safeOctet
    currentTunIpv6Enabled = ipv6Available

    val builder =
      Builder()
        .setSession("Wi-Fi Hub")
        .setMtu(1500)
        .addAddress("10.10.$safeOctet.2", 32)
        .addRoute("0.0.0.0", 0)
        .addDnsServer("10.10.$safeOctet.1")

    if (ipv6Available) {
      builder
        .addAddress("fd00:10:10::$safeOctet", 128)
        .addRoute("::", 0)
        .addDnsServer("fd00:10:10::1")
    }

    try {
      builder.addDisallowedApplication(packageName)
    } catch (_: Exception) {
    }

    val internetNets =
      underlyingNetworks.filter {
        cm.getNetworkCapabilities(it)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
      }
    if (internetNets.isNotEmpty()) {
      builder.setUnderlyingNetworks(internetNets.toTypedArray())
    }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
      val underlyingMetered =
        underlyingNetworks
          .all { net ->
            cm.getNetworkCapabilities(net)?.let {
              !it.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            } ?: false
          } && underlyingNetworks.isNotEmpty()
      builder.setMetered(underlyingMetered)
    }

    val pfd = builder.establish() ?: return
    tunInterface = pfd
    val tunnel = TunnelForwarder(this, localDns, trafficBalancer)
    forwarder = tunnel
    _tunnelActive.value = true
    tunnel.start(pfd.fileDescriptor)
  }

  private fun protectAndBind(socket: java.net.DatagramSocket): Boolean {
    if (!protect(socket)) return false
    val resolvedNet = getBestUnderlyingNetwork()
    resolvedNet?.let { net ->
      try {
        net.bindSocket(socket)
      } catch (_: Exception) {
      }
    }
    return true
  }

  @Synchronized
  private fun restartTunnelWithOctet(
    newOctet: Int,
    underlyingNetworks: List<Network>,
    adBlockerOn: Boolean,
    fastestDns: String,
  ) {
    if (isStopping) return
    forwarder?.resetSessions()
    stopTunnel()
    startTunnel(newOctet, underlyingNetworks, adBlockerOn, fastestDns)
  }

  @Synchronized
  private fun stopTunnel() {
    _tunnelActive.value = false
    forwarder?.stop()
    forwarder = null
    try {
      tunInterface?.close()
    } catch (_: Exception) {
    }
    tunInterface = null
  }

  private fun ensureNotificationChannel() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      val manager = getSystemService(NotificationManager::class.java)
      val channel =
        NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_channel_name),
            NotificationManager.IMPORTANCE_MIN,
          )
          .apply { setShowBadge(false) }
      manager.createNotificationChannel(channel)
    }
  }

  private fun buildNotification(): Notification {
    val openIntent =
      PendingIntent.getActivity(
        this,
        0,
        Intent(this, MainActivity::class.java).apply {
          flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        },
        PendingIntent.FLAG_IMMUTABLE,
      )
    return NotificationCompat.Builder(this, CHANNEL_ID)
      .setSmallIcon(android.R.drawable.stat_sys_warning)
      .setContentTitle(getString(R.string.service_notification_title))
      .setContentText(getString(R.string.vpn_notification_text))
      .setOngoing(true)
      .setSilent(true)
      .setPriority(NotificationCompat.PRIORITY_MIN)
      .setContentIntent(openIntent)
      .build()
  }

  companion object {
    private const val CHANNEL_ID = "wifi_hub_vpn"
    private const val NOTIFICATION_ID = 2002

    const val ACTION_START = "com.example.vpn.ACTION_START"
    const val ACTION_STOP = "com.example.vpn.ACTION_STOP"
    const val ACTION_ROTATE_IDENTITY = "com.example.vpn.ACTION_ROTATE_IDENTITY"
    const val ACTION_UPDATE_UNDERLYING = "com.example.vpn.ACTION_UPDATE_UNDERLYING"
    const val EXTRA_UNDERLYING_NETWORK = "extra_underlying_network"

    @Volatile var activeInstance: HubVpnService? = null
    private val _tunnelActive = MutableStateFlow(false)
    val tunnelActive: StateFlow<Boolean> = _tunnelActive.asStateFlow()

    fun start(context: Context, underlyingNetwork: Network? = null) {
      val intent =
        Intent(context, HubVpnService::class.java).apply {
          action = ACTION_START
          putExtra(EXTRA_UNDERLYING_NETWORK, underlyingNetwork)
        }
      try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
          context.startForegroundService(intent)
        } else {
          context.startService(intent)
        }
      } catch (_: Exception) {
      }
    }

    fun updateUnderlyingNetwork(context: Context, network: Network?) {
      updateUnderlyingNetworks(context, listOfNotNull(network))
    }

    fun updateUnderlyingNetworks(context: Context, networks: List<Network>) {
      val instance = activeInstance
      if (instance != null && !instance.isStopping) {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val app = context.applicationContext as? WiFiHubApplication
        val resolved =
          if (app != null) instance.mergeResolvedNetworks(cm, app, networks)
          else networks
        instance.applyUnderlyingNetworks(resolved)
      }
    }

    fun stop(context: Context) {
      _tunnelActive.value = false
      val instance = activeInstance
      if (instance != null) {
        instance.stopFromController()
      }
      try {
        context.stopService(Intent(context, HubVpnService::class.java))
      } catch (_: Exception) {
      }
    }

    fun rotateIdentity(context: Context) {
      activeInstance?.rotateIdentityFromController()
    }
  }
}
