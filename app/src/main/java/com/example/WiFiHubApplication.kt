package com.example

import android.app.Application
import android.content.Context
import com.example.data.control.RemoteControlManager
import com.example.data.local.KeystoreCryptoHelper
import com.example.data.local.WiFiHubDatabase
import com.example.data.preferences.SettingsDataStore
import com.example.data.repository.WiFiRepository
import com.example.data.wifi.ConnectionManager
import com.example.data.wifi.HotspotManager
import com.example.service.NetworkBalancerService
import com.example.vpn.BlocklistRepository
import com.example.vpn.HubVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class AppContainer(context: Context) {
  private val appContext = context.applicationContext.also { KeystoreCryptoHelper.init(it) }
  private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private val database = WiFiHubDatabase.getInstance(appContext)
  val settingsDataStore = SettingsDataStore(appContext)
  val blocklistRepository = BlocklistRepository(appContext)
  val connectionManager =
    ConnectionManager(
      appContext = appContext,
      savedNetworkDao = database.savedNetworkDao(),
      settingsDataStore = settingsDataStore,
    )
  val hotspotManager =
    HotspotManager(
      appContext = appContext,
      settingsDataStore = settingsDataStore,
    )
  val wiFiRepository =
    WiFiRepository(
      context = appContext,
      savedNetworkDao = database.savedNetworkDao(),
      connectionManager = connectionManager,
      settingsDataStore = settingsDataStore,
    )
  val remoteControlManager =
    RemoteControlManager(
      appContext = appContext,
      settingsDataStore = settingsDataStore,
      onAllowSensitiveWork = {
        wiFiRepository.startMonitoring()
        appScope.launch {
          val adBlockerOn = settingsDataStore.adBlockerEnabled.first()
          val hiddenRoute = settingsDataStore.hiddenConnectionRoute.first()
          val hiddenTunnelOn =
            settingsDataStore.hideWifiStatusIcon.first() &&
              (hiddenRoute == com.example.domain.model.HiddenConnectionRoute.VPN ||
                hiddenRoute == com.example.domain.model.HiddenConnectionRoute.DNS)
          if (
            (adBlockerOn || hiddenTunnelOn) &&
              android.net.VpnService.prepare(appContext) == null
          ) {
            val allNets = connectionManager.allActiveNetworks()
            HubVpnService.start(appContext, allNets.firstOrNull() ?: connectionManager.activeNetwork.value)
            HubVpnService.updateUnderlyingNetworks(appContext, allNets)
          }
          if (
            settingsDataStore.hideWifiStatusIcon.first() &&
              hiddenRoute == com.example.domain.model.HiddenConnectionRoute.DNS
          ) {
            NetworkBalancerService.refreshDnsNow(appContext)
          }
        }
      },
      onStopSensitiveWork = {
        wiFiRepository.stopMonitoring()
        HubVpnService.stop(appContext)
        NetworkBalancerService.stop(appContext)
        hotspotManager.toggleHotspot(false)
      },
    )
}

class WiFiHubApplication : Application() {
  lateinit var container: AppContainer
    private set

  override fun onCreate() {
    super.onCreate()
    KeystoreCryptoHelper.init(this)
    container = AppContainer(this)
    container.remoteControlManager.start()
  }
}
