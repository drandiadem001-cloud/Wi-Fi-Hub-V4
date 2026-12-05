package com.example.data.preferences

import android.annotation.SuppressLint
import android.content.Context
import android.provider.Settings
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.data.local.KeystoreCryptoHelper
import com.example.data.local.SavedNetworkDao
import com.example.data.local.SavedNetworkEntity
import com.example.domain.model.AppLanguage
import com.example.domain.model.HiddenConnectionRoute
import com.example.domain.model.HotspotSecurityType
import java.util.Locale
import java.util.UUID
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject

private val Context.settingsDataStore by preferencesDataStore(name = "wifi_hub_settings")

class SettingsDataStore(private val context: Context) {

  private val deviceIdMutex = Mutex()
  private val vaultMutex = Mutex()
  @Volatile private var cachedRemoteDeviceId: String? = null

  private object Keys {
    val ONBOARDING_COMPLETED = booleanPreferencesKey("onboarding_completed")
    val IN_APP_WIFI_ENABLED = booleanPreferencesKey("in_app_wifi_enabled")
    val MULTI_WIFI_ENABLED = booleanPreferencesKey("multi_wifi_enabled")
    val AD_BLOCKER_ENABLED = booleanPreferencesKey("ad_blocker_enabled")
    val HIDE_WIFI_STATUS_ICON = booleanPreferencesKey("hide_wifi_status_icon")
    val HIDDEN_CONNECTION_ROUTE = stringPreferencesKey("hidden_connection_route")
    val VPN_CONSENT_REQUESTED = booleanPreferencesKey("vpn_consent_requested")
    val LANGUAGE_CODE = stringPreferencesKey("language_code")
    val FASTEST_DNS = stringPreferencesKey("fastest_dns")
    val DEVICE_IDENTITY_TOKEN = stringPreferencesKey("device_identity_token")
    val TUNNEL_VIRTUAL_OCTET = intPreferencesKey("tunnel_virtual_octet")
    val HOTSPOT_SSID = stringPreferencesKey("hotspot_ssid")
    val HOTSPOT_SECURITY_TYPE = stringPreferencesKey("hotspot_security_type")
    val HOTSPOT_ENCRYPTED_PASSWORD = stringPreferencesKey("hotspot_encrypted_password")

    // Remote Control Protocol 2 (stable random device_id + Keystore-encrypted access_key only; never cache allowed)
    val REMOTE_DEVICE_ID = stringPreferencesKey("rc_device_id")
    val REMOTE_ENCRYPTED_ACCESS_KEY = stringPreferencesKey("rc_encrypted_access_key")

    // Encrypted backup vault for saved Wi-Fi networks & credentials
    val SAVED_NETWORKS_VAULT = stringPreferencesKey("saved_networks_vault")
  }

  private val defaultLanguageCode: String
    get() =
      if (Locale.getDefault().language == "ar") AppLanguage.ARABIC.code else AppLanguage.ENGLISH.code

  val onboardingCompleted: Flow<Boolean> =
    context.settingsDataStore.data.map { prefs -> prefs[Keys.ONBOARDING_COMPLETED] ?: false }

  val inAppWifiEnabled: Flow<Boolean> =
    context.settingsDataStore.data.map { prefs -> prefs[Keys.IN_APP_WIFI_ENABLED] ?: true }

  val multiWifiEnabled: Flow<Boolean> =
    context.settingsDataStore.data.map { prefs -> prefs[Keys.MULTI_WIFI_ENABLED] ?: false }

  val adBlockerEnabled: Flow<Boolean> =
    context.settingsDataStore.data.map { prefs -> prefs[Keys.AD_BLOCKER_ENABLED] ?: false }

  val hideWifiStatusIcon: Flow<Boolean> =
    context.settingsDataStore.data.map { prefs -> prefs[Keys.HIDE_WIFI_STATUS_ICON] ?: false }

  val hiddenConnectionRoute: Flow<HiddenConnectionRoute> =
    context.settingsDataStore.data.map { prefs ->
      HiddenConnectionRoute.fromName(prefs[Keys.HIDDEN_CONNECTION_ROUTE])
    }

  val vpnConsentRequested: Flow<Boolean> =
    context.settingsDataStore.data.map { prefs -> prefs[Keys.VPN_CONSENT_REQUESTED] ?: false }

  val language: Flow<AppLanguage> =
    context.settingsDataStore.data.map { prefs ->
      AppLanguage.fromCode(prefs[Keys.LANGUAGE_CODE] ?: defaultLanguageCode)
    }

  val fastestDns: Flow<String> =
    context.settingsDataStore.data.map { prefs -> prefs[Keys.FASTEST_DNS] ?: "1.1.1.1" }

  val tunnelVirtualOctet: Flow<Int> =
    context.settingsDataStore.data.map { prefs -> prefs[Keys.TUNNEL_VIRTUAL_OCTET] ?: 10 }

  val hotspotSsid: Flow<String> =
    context.settingsDataStore.data.map { prefs ->
      prefs[Keys.HOTSPOT_SSID]?.takeIf { it.isNotBlank() } ?: DEFAULT_HOTSPOT_SSID
    }

  val hotspotSecurityType: Flow<HotspotSecurityType> =
    context.settingsDataStore.data.map { prefs ->
      HotspotSecurityType.fromName(prefs[Keys.HOTSPOT_SECURITY_TYPE])
    }

  val hotspotPassword: Flow<String> =
    context.settingsDataStore.data.map { prefs ->
      val enc = prefs[Keys.HOTSPOT_ENCRYPTED_PASSWORD]
      if (enc.isNullOrBlank()) {
        DEFAULT_HOTSPOT_PASSWORD
      } else {
        KeystoreCryptoHelper.decrypt(enc) ?: DEFAULT_HOTSPOT_PASSWORD
      }
    }

  suspend fun setOnboardingCompleted(completed: Boolean) {
    context.settingsDataStore.edit { it[Keys.ONBOARDING_COMPLETED] = completed }
  }

  suspend fun setInAppWifiEnabled(enabled: Boolean) {
    context.settingsDataStore.edit { it[Keys.IN_APP_WIFI_ENABLED] = enabled }
  }

  suspend fun setMultiWifiEnabled(enabled: Boolean) {
    context.settingsDataStore.edit { it[Keys.MULTI_WIFI_ENABLED] = enabled }
  }

  suspend fun setAdBlockerEnabled(enabled: Boolean) {
    context.settingsDataStore.edit { it[Keys.AD_BLOCKER_ENABLED] = enabled }
  }

  suspend fun setHideWifiStatusIcon(hidden: Boolean) {
    context.settingsDataStore.edit { it[Keys.HIDE_WIFI_STATUS_ICON] = hidden }
  }

  suspend fun setHiddenConnectionRoute(route: HiddenConnectionRoute) {
    context.settingsDataStore.edit { it[Keys.HIDDEN_CONNECTION_ROUTE] = route.name }
  }

  suspend fun setVpnConsentRequested(requested: Boolean) {
    context.settingsDataStore.edit { it[Keys.VPN_CONSENT_REQUESTED] = requested }
  }

  suspend fun setLanguage(language: AppLanguage) {
    context.settingsDataStore.edit { it[Keys.LANGUAGE_CODE] = language.code }
  }

  suspend fun setFastestDns(dns: String) {
    context.settingsDataStore.edit { it[Keys.FASTEST_DNS] = dns }
  }

  suspend fun saveHotspotConfig(
    ssid: String,
    securityType: HotspotSecurityType,
    password: String,
  ) {
    val cleanSsid = ssid.trim().ifEmpty { DEFAULT_HOTSPOT_SSID }
    val encrypted =
      if (password.isNotEmpty()) KeystoreCryptoHelper.encrypt(password).orEmpty() else ""
    context.settingsDataStore.edit { prefs ->
      prefs[Keys.HOTSPOT_SSID] = cleanSsid
      prefs[Keys.HOTSPOT_SECURITY_TYPE] = securityType.name
      prefs[Keys.HOTSPOT_ENCRYPTED_PASSWORD] = encrypted
    }
  }

  suspend fun getOrCreateRemoteDeviceId(): String {
    cachedRemoteDeviceId?.let { return it }
    return deviceIdMutex.withLock {
      cachedRemoteDeviceId?.let { return@withLock it }
      val stableId = readStableAndroidDeviceId()
      val resolved =
        if (stableId != null) {
          val existing = context.settingsDataStore.data.first()[Keys.REMOTE_DEVICE_ID]?.trim()
          if (existing != stableId) {
            context.settingsDataStore.edit { prefs ->
              prefs[Keys.REMOTE_DEVICE_ID] = stableId
            }
          }
          stableId
        } else {
          val existing = context.settingsDataStore.data.first()[Keys.REMOTE_DEVICE_ID]?.trim()
          if (!existing.isNullOrBlank()) {
            existing
          } else {
            UUID.randomUUID().toString().also { created ->
              context.settingsDataStore.edit { prefs ->
                prefs[Keys.REMOTE_DEVICE_ID] = created
              }
            }
          }
        }
      cachedRemoteDeviceId = resolved
      resolved
    }
  }

  @SuppressLint("HardwareIds")
  private fun readStableAndroidDeviceId(): String? {
    val androidId =
      runCatching {
          Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)?.trim()
        }
        .getOrNull()
    if (
      androidId.isNullOrBlank() ||
        androidId.length < 8 ||
        androidId.equals("9774d56d682e549c", ignoreCase = true) ||
        androidId.all { it == '0' }
    ) {
      return null
    }
    val seed = "wifi-hub-device-v1:${context.packageName}:$androidId"
    return UUID.nameUUIDFromBytes(seed.toByteArray(Charsets.UTF_8)).toString()
  }

  suspend fun getRemoteAccessKey(): String? {
    val encrypted = context.settingsDataStore.data.first()[Keys.REMOTE_ENCRYPTED_ACCESS_KEY]
    if (encrypted.isNullOrBlank()) return null
    return KeystoreCryptoHelper.decrypt(encrypted)?.takeIf { it.isNotBlank() }
  }

  suspend fun saveRemoteAccessKey(key: String?) {
    val clean = key?.trim().orEmpty()
    context.settingsDataStore.edit { prefs ->
      if (clean.isEmpty()) {
        prefs.remove(Keys.REMOTE_ENCRYPTED_ACCESS_KEY)
      } else {
        val encrypted = KeystoreCryptoHelper.encrypt(clean).orEmpty()
        if (encrypted.isNotEmpty()) {
          prefs[Keys.REMOTE_ENCRYPTED_ACCESS_KEY] = encrypted
        }
      }
    }
  }

  suspend fun rotateIdentity(): Pair<String, Int> {
    val newToken = "wh-${UUID.randomUUID().toString().take(8)}"
    val currentOctet = tunnelVirtualOctet.first()
    val nextOctet = ((currentOctet + (7..43).random()) % 220) + 15
    context.settingsDataStore.edit { prefs ->
      prefs[Keys.DEVICE_IDENTITY_TOKEN] = newToken
      prefs[Keys.TUNNEL_VIRTUAL_OCTET] = nextOctet
    }
    return newToken to nextOctet
  }

  data class VaultSavedNetwork(
    val ssid: String,
    val bssid: String,
    val customName: String?,
    val securityName: String,
    val bandLabel: String,
    val lastConnectedAt: Long,
    val password: String?,
    val isHidden: Boolean,
  )

  suspend fun upsertSavedNetworkVault(entity: SavedNetworkEntity, plainPassword: String?) {
    vaultMutex.withLock {
      val list = readVaultLocked().toMutableList()
      val idx = list.indexOfFirst { it.ssid.trim() == entity.ssid.trim() }
      val resolvedPassword =
        plainPassword?.takeIf { it.isNotEmpty() }
          ?: KeystoreCryptoHelper.decrypt(entity.encryptedPassword)?.takeIf { it.isNotEmpty() }
          ?: idx.takeIf { it >= 0 }?.let { list[it].password }
      val nextItem =
        VaultSavedNetwork(
          ssid = entity.ssid.trim(),
          bssid = entity.bssid,
          customName = entity.customName ?: idx.takeIf { it >= 0 }?.let { list[it].customName },
          securityName = entity.securityName,
          bandLabel = entity.bandLabel,
          lastConnectedAt = maxOf(entity.lastConnectedAt, idx.takeIf { it >= 0 }?.let { list[it].lastConnectedAt } ?: 0L),
          password = resolvedPassword,
          isHidden = entity.isHidden || (idx >= 0 && list[idx].isHidden),
        )
      if (idx >= 0) list[idx] = nextItem else list.add(nextItem)
      writeVaultLocked(list)
    }
  }

  suspend fun updateSavedNetworkVaultCustomName(ssid: String, customName: String?) {
    vaultMutex.withLock {
      val cleanSsid = ssid.trim()
      val list = readVaultLocked().toMutableList()
      val idx = list.indexOfFirst { it.ssid.trim() == cleanSsid }
      if (idx >= 0) {
        list[idx] = list[idx].copy(customName = customName)
        writeVaultLocked(list)
      }
    }
  }

  suspend fun removeSavedNetworkVault(ssid: String) {
    vaultMutex.withLock {
      val cleanSsid = ssid.trim()
      val list = readVaultLocked().filterNot { it.ssid.trim() == cleanSsid }
      writeVaultLocked(list)
    }
  }

  suspend fun findInSavedNetworkVault(ssid: String, bssid: String? = null): VaultSavedNetwork? {
    return vaultMutex.withLock {
      val list = readVaultLocked()
      val cleanSsid = ssid.trim()
      list.firstOrNull { it.ssid.trim() == cleanSsid }
        ?: bssid?.takeIf { it.isNotBlank() && it != "02:00:00:00:00:00" && it != "00:00:00:00:00:00" }
          ?.let { mac -> list.firstOrNull { it.bssid.equals(mac, ignoreCase = true) } }
    }
  }

  suspend fun restoreVaultToDaoIfNeeded(dao: SavedNetworkDao) {
    val existing = dao.getAll()
    val vault = vaultMutex.withLock { readVaultLocked() }
    val existingBySsid = existing.associateBy { it.ssid.trim() }

    for (entry in vault) {
      val cleanSsid = entry.ssid.trim()
      if (cleanSsid.isEmpty()) continue
      val roomMatch = existingBySsid[cleanSsid]
      val roomPw = roomMatch?.encryptedPassword?.let { KeystoreCryptoHelper.decrypt(it) }
      if (roomMatch == null || (roomPw.isNullOrEmpty() && !entry.password.isNullOrEmpty())) {
        val encPw =
          entry.password?.takeIf { it.isNotEmpty() }?.let { KeystoreCryptoHelper.encrypt(it) }
            ?: roomMatch?.encryptedPassword
        dao.upsert(
          SavedNetworkEntity(
            ssid = cleanSsid,
            bssid = entry.bssid.ifBlank { roomMatch?.bssid.orEmpty() },
            customName = roomMatch?.customName ?: entry.customName,
            securityName = entry.securityName.ifBlank { roomMatch?.securityName ?: "WPA2" },
            bandLabel = entry.bandLabel.ifBlank { roomMatch?.bandLabel ?: "5 GHz" },
            lastConnectedAt = maxOf(entry.lastConnectedAt, roomMatch?.lastConnectedAt ?: 0L),
            encryptedPassword = encPw,
            isHidden = entry.isHidden || (roomMatch?.isHidden == true),
          )
        )
      }
    }

    // Backfill vault with any Room entries not yet stored in vault
    var vaultDirty = false
    val updatedVault = vault.toMutableList()
    for (row in existing) {
      val cleanSsid = row.ssid.trim()
      if (cleanSsid.isEmpty()) continue
      val pw = KeystoreCryptoHelper.decrypt(row.encryptedPassword)?.takeIf { it.isNotEmpty() }
      val idx = updatedVault.indexOfFirst { it.ssid.trim() == cleanSsid }
      if (idx < 0) {
        updatedVault.add(
          VaultSavedNetwork(
            ssid = cleanSsid,
            bssid = row.bssid,
            customName = row.customName,
            securityName = row.securityName,
            bandLabel = row.bandLabel,
            lastConnectedAt = row.lastConnectedAt,
            password = pw,
            isHidden = row.isHidden,
          )
        )
        vaultDirty = true
      } else if (updatedVault[idx].password.isNullOrEmpty() && !pw.isNullOrEmpty()) {
        updatedVault[idx] = updatedVault[idx].copy(password = pw)
        vaultDirty = true
      }
    }
    if (vaultDirty) {
      vaultMutex.withLock { writeVaultLocked(updatedVault) }
    }
  }

  private suspend fun readVaultLocked(): List<VaultSavedNetwork> {
    val encrypted = context.settingsDataStore.data.first()[Keys.SAVED_NETWORKS_VAULT]
    if (encrypted.isNullOrBlank()) return emptyList()
    val raw = KeystoreCryptoHelper.decrypt(encrypted) ?: return emptyList()
    return runCatching {
      val arr = JSONArray(raw)
      buildList(arr.length()) {
        for (i in 0 until arr.length()) {
          val o = arr.optJSONObject(i) ?: continue
          val ssid = o.optString("ssid", "").trim()
          if (ssid.isEmpty()) continue
          add(
            VaultSavedNetwork(
              ssid = ssid,
              bssid = o.optString("bssid", ""),
              customName = o.optString("customName", "").takeIf { it.isNotBlank() },
              securityName = o.optString("securityName", "WPA2"),
              bandLabel = o.optString("bandLabel", "5 GHz"),
              lastConnectedAt = o.optLong("lastConnectedAt", 0L),
              password = o.optString("password", "").takeIf { it.isNotEmpty() },
              isHidden = o.optBoolean("isHidden", false),
            )
          )
        }
      }
    }.getOrDefault(emptyList())
  }

  private suspend fun writeVaultLocked(list: List<VaultSavedNetwork>) {
    val arr = JSONArray()
    for (item in list) {
      val o =
        JSONObject()
          .put("ssid", item.ssid)
          .put("bssid", item.bssid)
          .put("customName", item.customName.orEmpty())
          .put("securityName", item.securityName)
          .put("bandLabel", item.bandLabel)
          .put("lastConnectedAt", item.lastConnectedAt)
          .put("password", item.password.orEmpty())
          .put("isHidden", item.isHidden)
      arr.put(o)
    }
    val encrypted = KeystoreCryptoHelper.encrypt(arr.toString()).orEmpty()
    if (encrypted.isNotEmpty()) {
      context.settingsDataStore.edit { prefs ->
        prefs[Keys.SAVED_NETWORKS_VAULT] = encrypted
      }
    }
  }

  companion object {
    const val DEFAULT_HOTSPOT_SSID = "Wi-Fi Hub"
    const val DEFAULT_HOTSPOT_PASSWORD = "WiFiHub123"
  }
}
