package com.example

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.MotionEvent
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.data.control.RemoteControlClient
import com.example.domain.model.AppLanguage
import com.example.domain.model.AppScreen
import com.example.domain.model.HiddenConnectionRoute
import com.example.domain.model.RemoteGatePhase
import com.example.service.NetworkBalancerService
import com.example.ui.navigation.WiFiHubNavHost
import com.example.ui.screens.SplashScreen
import com.example.ui.theme.WiFiHubTheme
import com.example.ui.viewmodel.WiFiHubViewModel
import com.example.util.LocaleHelper
import com.example.util.PermissionHelper

class MainActivity : ComponentActivity() {

  private val viewModel: WiFiHubViewModel by viewModels()

  override fun dispatchTouchEvent(ev: MotionEvent?): Boolean {
    if (ev?.actionMasked == MotionEvent.ACTION_DOWN || ev?.actionMasked == MotionEvent.ACTION_MOVE) {
      viewModel.recordUserInteraction()
    }
    return super.dispatchTouchEvent(ev)
  }

  override fun onUserInteraction() {
    super.onUserInteraction()
    viewModel.recordUserInteraction()
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    val splashScreen = installSplashScreen()
    super.onCreate(savedInstanceState)
    viewModel.prepareForLaunch()
    splashScreen.setKeepOnScreenCondition { false }
    enableEdgeToEdge()

    setContent {
      val startupReady by viewModel.startupReady.collectAsStateWithLifecycle()
      val currentScreen by viewModel.currentScreen.collectAsStateWithLifecycle()
      val uiState by viewModel.uiState.collectAsStateWithLifecycle()
      val baseContext = LocalContext.current
      val lifecycleOwner = LocalLifecycleOwner.current

      var permissionDenied by rememberSaveable { mutableStateOf(false) }
      var permanentlyDenied by rememberSaveable { mutableStateOf(false) }
      var requestedOnce by rememberSaveable { mutableStateOf(false) }
      var dnsNotifRequestedOnce by rememberSaveable { mutableStateOf(false) }
      var pendingAdBlockerEnable by rememberSaveable { mutableStateOf(false) }
      var pendingHiddenRouteName by rememberSaveable { mutableStateOf<String?>(null) }
      var isVpnPromptShowing by rememberSaveable { mutableStateOf(false) }

      val dnsNotificationLauncher =
        rememberLauncherForActivityResult(
          contract = ActivityResultContracts.RequestPermission()
        ) { granted ->
          if (granted) {
            NetworkBalancerService.refreshDnsNow(this@MainActivity)
          }
        }

      val permissionLauncher =
        rememberLauncherForActivityResult(
          contract = ActivityResultContracts.RequestMultiplePermissions()
        ) { results ->
          val allGranted = results.values.all { it }
          viewModel.onPermissionUpdated()
          if (allGranted || PermissionHelper.hasScanPermissions(this)) {
            permissionDenied = false
            permanentlyDenied = false
            viewModel.completeOnboarding()
          } else {
            permissionDenied = true
            val canShowRationale =
              PermissionHelper.requiredScanPermissions().any { perm ->
                ActivityCompat.shouldShowRequestPermissionRationale(this, perm)
              }
            permanentlyDenied = requestedOnce && !canShowRationale
          }
        }

      var pendingHotspotSsid by rememberSaveable { mutableStateOf("") }
      var pendingHotspotSecurityName by rememberSaveable { mutableStateOf("PASSWORD") }
      var pendingHotspotPassword by rememberSaveable { mutableStateOf("") }

      val hotspotPermissionLauncher =
        rememberLauncherForActivityResult(
          contract = ActivityResultContracts.RequestMultiplePermissions()
        ) {
          if (PermissionHelper.hasHotspotPermissions(this)) {
            viewModel.toggleHotspotWithConfig(
              enable = true,
              ssid = pendingHotspotSsid,
              securityType = com.example.domain.model.HotspotSecurityType.fromName(pendingHotspotSecurityName),
              password = pendingHotspotPassword,
            )
          }
        }

      val vpnConsentLauncher =
        rememberLauncherForActivityResult(
          contract = ActivityResultContracts.StartActivityForResult()
        ) { result ->
          val enableAdBlock = pendingAdBlockerEnable
          val targetHiddenRoute =
            pendingHiddenRouteName?.let { HiddenConnectionRoute.fromName(it) }
              ?.takeIf { it != HiddenConnectionRoute.NONE }
          pendingAdBlockerEnable = false
          pendingHiddenRouteName = null
          isVpnPromptShowing = false
          if (result.resultCode == RESULT_OK) {
            viewModel.onVpnConsentGranted(
              enableAdBlocker = enableAdBlock,
              hiddenRouteToEnable = targetHiddenRoute,
            )
            if (
              targetHiddenRoute == HiddenConnectionRoute.DNS &&
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(
                  this@MainActivity,
                  Manifest.permission.POST_NOTIFICATIONS,
                ) != PackageManager.PERMISSION_GRANTED &&
                (!dnsNotifRequestedOnce ||
                  ActivityCompat.shouldShowRequestPermissionRationale(
                    this@MainActivity,
                    Manifest.permission.POST_NOTIFICATIONS,
                  ))
            ) {
              dnsNotifRequestedOnce = true
              dnsNotificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
          } else {
            viewModel.onVpnConsentDeclined(
              fromAdBlockerToggle = enableAdBlock,
              declinedHiddenRoute = targetHiddenRoute,
            )
          }
        }

      val wifiAddNetworksLauncher =
        rememberLauncherForActivityResult(
          contract = ActivityResultContracts.StartActivityForResult()
        ) {
          viewModel.onResumeCheck()
        }

      LaunchedEffect(viewModel.pendingSystemAddIntent) {
        viewModel.pendingSystemAddIntent.collect { intent ->
          runCatching { wifiAddNetworksLauncher.launch(intent) }
        }
      }

      val latestCurrentScreen by rememberUpdatedState(currentScreen)
      val latestContentAllowed by rememberUpdatedState(uiState.remoteControlState.isContentAllowed)
      val latestHideWifiIcon by rememberUpdatedState(uiState.hideWifiStatusIcon)
      val latestHiddenRoute by rememberUpdatedState(uiState.hiddenConnectionRoute)
      DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
          if (event == Lifecycle.Event.ON_RESUME) {
            if (!this@MainActivity.isFinishing && !this@MainActivity.isDestroyed) {
              viewModel.onResumeCheck()
            }
            if (
              latestContentAllowed &&
                latestCurrentScreen == AppScreen.Onboarding &&
                PermissionHelper.hasScanPermissions(this@MainActivity)
            ) {
              viewModel.completeOnboarding()
            }
            if (
              latestContentAllowed &&
                latestHideWifiIcon &&
                latestHiddenRoute == HiddenConnectionRoute.DNS
            ) {
              NetworkBalancerService.refreshDnsNow(this@MainActivity)
            }
          } else if (event == Lifecycle.Event.ON_PAUSE) {
            viewModel.onPauseCheck()
          }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
      }

      val localizedContext =
        remember(uiState.language, baseContext) {
          LocaleHelper.localizedContext(baseContext, uiState.language)
        }

      val rcState = uiState.remoteControlState
      LaunchedEffect(
        rcState.isContentAllowed,
        uiState.hideWifiStatusIcon,
        uiState.hiddenConnectionRoute,
      ) {
        if (
          rcState.isContentAllowed &&
            uiState.hideWifiStatusIcon &&
            uiState.hiddenConnectionRoute == HiddenConnectionRoute.DNS
        ) {
          NetworkBalancerService.refreshDnsNow(this@MainActivity)
        }
      }

      LaunchedEffect(rcState.phase) {
        if (
          rcState.phase == RemoteGatePhase.EXIT_TASK &&
            !this@MainActivity.isFinishing &&
            !this@MainActivity.isDestroyed
        ) {
          finishAndRemoveTask()
        }
      }

      if (!startupReady) {
        WiFiHubTheme(language = uiState.language) { SplashScreen() }
        return@setContent
      }

      val layoutDirection =
        if (uiState.language == AppLanguage.ARABIC) LayoutDirection.Rtl else LayoutDirection.Ltr

      CompositionLocalProvider(
        LocalContext provides localizedContext,
        LocalConfiguration provides localizedContext.resources.configuration,
        LocalLayoutDirection provides layoutDirection,
      ) {
        WiFiHubTheme(language = uiState.language) {
          WiFiHubNavHost(
            uiState = uiState,
            currentScreen = currentScreen,
            pendingPasswordPrompt = viewModel.pendingPasswordPrompt,
            permissionDenied = permissionDenied,
            permanentlyDenied = permanentlyDenied,
            onNavigate = viewModel::navigateTo,
            onRequestPermission = {
              requestedOnce = true
              permissionLauncher.launch(PermissionHelper.requiredScanPermissions())
            },
            onOpenAppSettings = {
              val intent =
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                  data = Uri.fromParts("package", packageName, null)
                }
              startActivity(intent)
            },
            onEnableWifi = {
              viewModel.setInAppWifiPower(true)
              val panelIntent =
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                  Intent(Settings.Panel.ACTION_WIFI)
                } else {
                  Intent(Settings.ACTION_WIFI_SETTINGS)
                }
              startActivity(panelIntent)
            },
            onToggleWifiPower = { enable ->
              viewModel.setInAppWifiPower(enable)
              if (enable && !uiState.isWifiEnabled) {
                val panelIntent =
                  if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    Intent(Settings.Panel.ACTION_WIFI)
                  } else {
                    Intent(Settings.ACTION_WIFI_SETTINGS)
                  }
                runCatching { startActivity(panelIntent) }
              }
            },
            onSelectLanguage = viewModel::setLanguage,
            onConnect = viewModel::connectToNetwork,
            onConnectSavedOrPrompt = viewModel::connectWithSavedOrPrompt,
            onCancelConnect = viewModel::cancelConnection,
            onClearConnectError = viewModel::clearConnectError,
            onRenameNetwork = viewModel::renameNetwork,
            onChangeIdentity = viewModel::changeIdentity,
            onDisconnectNetwork = { ssid -> viewModel.disconnectNetwork(ssid) {} },
            onForgetNetwork = { ssid -> viewModel.forgetNetwork(ssid) {} },
            onToggleAdBlocker = { enable ->
              if (enable) {
                val prepareIntent = VpnService.prepare(this@MainActivity)
                if (prepareIntent != null && !isVpnPromptShowing) {
                  pendingAdBlockerEnable = true
                  isVpnPromptShowing = true
                  vpnConsentLauncher.launch(prepareIntent)
                } else if (prepareIntent == null) {
                  viewModel.setAdBlockerEnabled(true)
                }
              } else {
                viewModel.setAdBlockerEnabled(false)
              }
            },
            onToggleHideWifiIcon = viewModel::setHideWifiStatusIcon,
            onToggleMultiWifi = viewModel::setMultiWifiEnabled,
            onSelectHiddenConnectionRoute = { route ->
              if (route == HiddenConnectionRoute.VPN || route == HiddenConnectionRoute.DNS) {
                val prepareIntent = VpnService.prepare(this@MainActivity)
                if (prepareIntent != null && !isVpnPromptShowing) {
                  pendingHiddenRouteName = route.name
                  isVpnPromptShowing = true
                  vpnConsentLauncher.launch(prepareIntent)
                } else if (prepareIntent == null) {
                  viewModel.setHiddenConnectionRoute(route)
                  if (
                    route == HiddenConnectionRoute.DNS &&
                      Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                      ContextCompat.checkSelfPermission(
                        this@MainActivity,
                        Manifest.permission.POST_NOTIFICATIONS,
                      ) != PackageManager.PERMISSION_GRANTED &&
                      (!dnsNotifRequestedOnce ||
                        ActivityCompat.shouldShowRequestPermissionRationale(
                          this@MainActivity,
                          Manifest.permission.POST_NOTIFICATIONS,
                        ))
                  ) {
                    dnsNotifRequestedOnce = true
                    dnsNotificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                  }
                }
              } else {
                viewModel.setHiddenConnectionRoute(route)
              }
            },
            onToggleHotspot = { enable, ssid, securityType, password ->
              if (enable && !PermissionHelper.hasHotspotPermissions(this@MainActivity)) {
                pendingHotspotSsid = ssid
                pendingHotspotSecurityName = securityType.name
                pendingHotspotPassword = password
                hotspotPermissionLauncher.launch(PermissionHelper.requiredHotspotPermissions())
              } else {
                viewModel.toggleHotspotWithConfig(enable, ssid, securityType, password)
              }
            },
            onSaveHotspotConfig = viewModel::saveHotspotConfig,
            onClearHotspotError = viewModel::clearHotspotError,
            onSubmitAccessKey = viewModel::submitAccessKey,
            onRetryControlSync = viewModel::retryControlSync,
            onOpenUpdateUrl = { url ->
              val sanitized = RemoteControlClient.sanitizeUpdateUrl(url)
              if (sanitized != null) {
                runCatching {
                  startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(sanitized)))
                }
              }
            },
            onCloseApp = { finishAndRemoveTask() },
          )
        }
      }
    }
  }

  override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    setIntent(intent)
    viewModel.prepareForLaunch()
  }
}
