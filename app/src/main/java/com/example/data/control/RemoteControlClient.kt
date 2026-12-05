package com.example.data.control

import com.example.domain.model.RemoteControlConfig
import com.example.domain.model.RemoteDenialReason
import com.example.domain.model.RemoteUpdateInfo
import com.example.domain.model.UnreachableCause
import java.io.IOException
import java.net.SocketTimeoutException
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import javax.net.ssl.HttpsURLConnection
import kotlin.math.abs
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject

sealed class RemoteServerResult {
  data class Verified(
    val allowed: Boolean,
    val reason: RemoteDenialReason,
    val ts: Long,
    val adsEnabled: Boolean,
    val action: String,
    val keyRequired: Boolean,
    val signatureRequired: Boolean,
    val checkIntervalMs: Long,
    val leaseSeconds: Long,
    val update: RemoteUpdateInfo?,
  ) : RemoteServerResult()

  data class InvalidSignature(val detail: String) : RemoteServerResult()

  data class Unreachable(
    val cause: UnreachableCause,
    val httpCode: Int? = null,
    val serverDateSeconds: Long? = null,
  ) : RemoteServerResult()
}

class RemoteControlClient(
  private val endpoint: String = RemoteControlConfig.CHECK_ENDPOINT,
  private val signingSecret: String = RemoteControlConfig.SIGNING_SECRET,
) {

  private val requestExecutor =
    Executors.newCachedThreadPool { runnable ->
      Thread(runnable, "RemoteControlHttp").apply { isDaemon = true }
    }
  private val activeConnections = ConcurrentHashMap.newKeySet<HttpsURLConnection>()

  init {
    val parsed = URL(endpoint.trim())
    require(parsed.protocol.equals("https", ignoreCase = true) && !parsed.host.isNullOrBlank()) {
      "RemoteControlClient requires a valid HTTPS endpoint"
    }
    require(signingSecret.isNotBlank()) { "RemoteControlClient requires a non-blank signingSecret" }
  }

  fun cancelActiveRequests() {
    activeConnections.forEach { conn -> runCatching { conn.disconnect() } }
    activeConnections.clear()
  }

  suspend fun check(
    deviceId: String,
    nonce: String,
    deviceName: String,
    appVersion: String,
    accessKey: String,
    certificateSha256: String,
    devicePublicKey: String,
    deviceSignature: String,
    activity: String,
    requestTs: Long,
  ): RemoteServerResult =
    withContext(Dispatchers.IO) {
      val payloadBytes =
        JSONObject()
          .put("device_id", deviceId)
          .put("nonce", nonce)
          .put("device_name", deviceName)
          .put("platform", RemoteControlConfig.PLATFORM)
          .put("app_version", appVersion)
          .put("access_key", accessKey)
          .put("certificate_sha256", certificateSha256)
          .put("device_public_key", devicePublicKey)
          .put("device_signature", deviceSignature)
          .put("activity", activity)
          .put("request_ts", requestTs)
          .toString()
          .toByteArray(Charsets.UTF_8)

      withTimeoutOrNull(9_500L) {
        suspendCancellableCoroutine<RemoteServerResult> { cont ->
          val currentConn = java.util.concurrent.atomic.AtomicReference<HttpsURLConnection?>(null)
          val future =
            requestExecutor.submit {
              try {
                val timeoutMs =
                  RemoteControlConfig.HTTP_TIMEOUT_SECONDS.toInt().coerceAtLeast(8) * 1_000
                val url = URL(endpoint)
                val conn =
                  (url.openConnection() as HttpsURLConnection).apply {
                    currentConn.set(this)
                    activeConnections.add(this)
                    requestMethod = "POST"
                    connectTimeout = 7_500
                    readTimeout = timeoutMs
                    useCaches = false
                    doInput = true
                    doOutput = true
                    instanceFollowRedirects = false
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                    setRequestProperty("Accept", "application/json")
                    setRequestProperty("Cache-Control", "no-store")
                    setRequestProperty("Connection", "Keep-Alive")
                    setFixedLengthStreamingMode(payloadBytes.size)
                  }

                conn.outputStream.use { out ->
                  out.write(payloadBytes)
                  out.flush()
                }

                val httpCode = conn.responseCode
                val contentType = conn.getHeaderField("Content-Type")
                val dateMs = conn.getHeaderFieldDate("Date", 0L)
                val serverDateSec = if (dateMs > 0L) dateMs / 1_000L else null
                val stream =
                  if (httpCode in 200..299) conn.inputStream else conn.errorStream
                val rawBody =
                  stream?.use { it.bufferedReader(Charsets.UTF_8).readText() }.orEmpty()

                val result =
                  parseAndVerifyResponse(
                    httpCode = httpCode,
                    contentType = contentType,
                    rawBody = rawBody,
                    expectedNonce = nonce,
                    nowUnixSeconds = System.currentTimeMillis() / 1_000L,
                    serverDateSeconds = serverDateSec,
                  )
                if (cont.isActive) {
                  cont.resumeWith(Result.success(result))
                }
              } catch (_: SocketTimeoutException) {
                if (cont.isActive) {
                  cont.resumeWith(
                    Result.success(RemoteServerResult.Unreachable(UnreachableCause.SERVER_ERROR))
                  )
                }
              } catch (_: IOException) {
                if (cont.isActive) {
                  cont.resumeWith(
                    Result.success(RemoteServerResult.Unreachable(UnreachableCause.NETWORK_OFFLINE))
                  )
                }
              } catch (_: Throwable) {
                if (cont.isActive) {
                  cont.resumeWith(
                    Result.success(RemoteServerResult.Unreachable(UnreachableCause.NETWORK_OFFLINE))
                  )
                }
              } finally {
                currentConn.getAndSet(null)?.let { c ->
                  activeConnections.remove(c)
                  runCatching { c.disconnect() }
                }
              }
            }

          cont.invokeOnCancellation {
            currentConn.getAndSet(null)?.let { c ->
              activeConnections.remove(c)
              runCatching { c.disconnect() }
            }
            future.cancel(true)
          }
        }
      } ?: run {
        cancelActiveRequests()
        RemoteServerResult.Unreachable(UnreachableCause.NETWORK_OFFLINE)
      }
    }

  internal fun parseAndVerifyResponse(
    httpCode: Int,
    contentType: String?,
    rawBody: String,
    expectedNonce: String,
    nowUnixSeconds: Long,
    serverDateSeconds: Long? = null,
  ): RemoteServerResult {
    when {
      httpCode == 404 ->
        return RemoteServerResult.Unreachable(
          UnreachableCause.ENDPOINT_NOT_FOUND,
          httpCode,
          serverDateSeconds,
        )
      httpCode == 400 ->
        return RemoteServerResult.Unreachable(
          UnreachableCause.BAD_REQUEST,
          httpCode,
          serverDateSeconds,
        )
      httpCode in 500..599 ->
        return RemoteServerResult.Unreachable(
          UnreachableCause.SERVER_ERROR,
          httpCode,
          serverDateSeconds,
        )
      httpCode != 200 ->
        return RemoteServerResult.Unreachable(
          UnreachableCause.SERVER_ERROR,
          httpCode,
          serverDateSeconds,
        )
    }

    val trimmed = rawBody.trim()
    val ctLower = contentType?.lowercase().orEmpty()
    if (
      ctLower.contains("text/html") ||
        trimmed.startsWith("<") ||
        (ctLower.isNotEmpty() && !ctLower.contains("json") && !trimmed.startsWith("{"))
    ) {
      return RemoteServerResult.Unreachable(UnreachableCause.INVALID_RESPONSE, httpCode)
    }

    val outer =
      runCatching { JSONObject(trimmed) }.getOrNull()
        ?: return RemoteServerResult.Unreachable(UnreachableCause.INVALID_RESPONSE, httpCode)

    if ((outer.opt("ok") as? Boolean) != true) {
      return RemoteServerResult.Unreachable(UnreachableCause.SERVER_ERROR, httpCode)
    }

    val signedPayloadStr = outer.opt("signed_payload") as? String
    val signatureV2 = outer.opt("signature_v2") as? String
    if (signedPayloadStr.isNullOrEmpty() || !RemoteControlCrypto.isValidLowerHex64(signatureV2)) {
      return RemoteServerResult.InvalidSignature("Missing or malformed signature_v2")
    }

    val expectedSig = RemoteControlCrypto.hmacSha256Hex(signingSecret, signedPayloadStr)
    if (!RemoteControlCrypto.constantTimeEquals(expectedSig, signatureV2!!)) {
      return RemoteServerResult.InvalidSignature("signature_v2 mismatch")
    }

    val payload =
      runCatching { JSONObject(signedPayloadStr) }.getOrNull()
        ?: return RemoteServerResult.InvalidSignature("Unparseable signed_payload")

    if (payload.has("protocol") && (payload.opt("protocol") as? Number)?.toInt() != 2) {
      return RemoteServerResult.InvalidSignature("Unexpected protocol version")
    }
    if (
      payload.has("protocol_version") &&
        (payload.opt("protocol_version") as? Number)?.toInt() != 2
    ) {
      return RemoteServerResult.InvalidSignature("Unexpected protocol_version")
    }

    val respNonce = payload.opt("nonce") as? String
    if (respNonce == null || respNonce != expectedNonce) {
      return RemoteServerResult.InvalidSignature("Nonce mismatch")
    }

    val tsNum =
      payload.opt("ts") as? Number ?: return RemoteServerResult.InvalidSignature("Invalid ts type")
    val tsDouble = tsNum.toDouble()
    if (!tsDouble.isFinite()) {
      return RemoteServerResult.InvalidSignature("Non-finite ts")
    }
    val tsLong = tsDouble.toLong()
    if (abs(nowUnixSeconds - tsLong) > RemoteControlConfig.MAX_CLOCK_SKEW_SECONDS) {
      return RemoteServerResult.Unreachable(UnreachableCause.CLOCK_SKEW, httpCode)
    }

    val allowed =
      payload.opt("allowed") as? Boolean
        ?: return RemoteServerResult.InvalidSignature("Invalid allowed type")

    val reasonStr =
      payload.opt("reason") as? String
        ?: return RemoteServerResult.InvalidSignature("Invalid reason type")
    val reason =
      RemoteDenialReason.fromWire(reasonStr)
        ?: return RemoteServerResult.InvalidSignature("Unknown reason: $reasonStr")

    val adsObj =
      payload.opt("ads") as? JSONObject
        ?: return RemoteServerResult.InvalidSignature("Missing ads object")
    val adsEnabled =
      adsObj.opt("enabled") as? Boolean
        ?: return RemoteServerResult.InvalidSignature("Invalid ads.enabled type")

    val controlsObj =
      payload.opt("controls") as? JSONObject
        ?: return RemoteServerResult.InvalidSignature("Missing controls object")

    val action =
      (controlsObj.opt("action") as? String)?.trim()?.lowercase()
        ?: return RemoteServerResult.InvalidSignature("Missing controls.action")
    if (action !in ALLOWED_ACTIONS) {
      return RemoteServerResult.InvalidSignature("Unknown controls.action: $action")
    }

    val keyRequired =
      if (controlsObj.has("key_required")) {
        controlsObj.opt("key_required") as? Boolean
          ?: return RemoteServerResult.InvalidSignature("Invalid key_required type")
      } else {
        false
      }

    val signatureRequired =
      if (controlsObj.has("signature_required")) {
        controlsObj.opt("signature_required") as? Boolean
          ?: return RemoteServerResult.InvalidSignature("Invalid signature_required type")
      } else {
        false
      }

    val checkIntervalMs =
      if (controlsObj.has("check_interval_ms")) {
        val num =
          controlsObj.opt("check_interval_ms") as? Number
            ?: return RemoteServerResult.InvalidSignature("Invalid check_interval_ms type")
        val d = num.toDouble()
        if (!d.isFinite()) return RemoteServerResult.InvalidSignature("Non-finite check_interval_ms")
        d.toLong().coerceIn(1_000L, 60_000L)
      } else {
        RemoteControlConfig.DEFAULT_CHECK_INTERVAL_MS
      }

    val leaseSeconds =
      if (controlsObj.has("lease_seconds")) {
        val num =
          controlsObj.opt("lease_seconds") as? Number
            ?: return RemoteServerResult.InvalidSignature("Invalid lease_seconds type")
        val d = num.toDouble()
        if (!d.isFinite()) return RemoteServerResult.InvalidSignature("Non-finite lease_seconds")
        d.toLong().coerceIn(1L, RemoteControlConfig.MAX_LEASE_SECONDS)
      } else {
        RemoteControlConfig.MAX_LEASE_SECONDS
      }

    val updateObj =
      when {
        controlsObj.has("update") && !controlsObj.isNull("update") ->
          controlsObj.opt("update") as? JSONObject
            ?: return RemoteServerResult.InvalidSignature("Invalid controls.update type")
        payload.has("update") && !payload.isNull("update") ->
          payload.opt("update") as? JSONObject
            ?: return RemoteServerResult.InvalidSignature("Invalid update type")
        else -> null
      }

    val updateInfo =
      if (updateObj != null) {
        val enabled =
          updateObj.opt("enabled") as? Boolean
            ?: return RemoteServerResult.InvalidSignature("Invalid update.enabled type")
        val rawUrl =
          if (updateObj.has("url") && !updateObj.isNull("url")) {
            updateObj.opt("url") as? String
              ?: return RemoteServerResult.InvalidSignature("Invalid update.url type")
          } else {
            ""
          }
        val buttonLabel =
          if (updateObj.has("button_label") && !updateObj.isNull("button_label")) {
            (updateObj.opt("button_label") as? String)?.trim().orEmpty()
          } else {
            ""
          }
        RemoteUpdateInfo(
          enabled = enabled,
          url = sanitizeUpdateUrl(rawUrl),
          buttonLabel = buttonLabel,
        )
      } else {
        null
      }

    return RemoteServerResult.Verified(
      allowed = allowed,
      reason = reason,
      ts = tsLong,
      adsEnabled = adsEnabled,
      action = action,
      keyRequired = keyRequired,
      signatureRequired = signatureRequired,
      checkIntervalMs = checkIntervalMs,
      leaseSeconds = leaseSeconds,
      update = updateInfo,
    )
  }

  companion object {
    private val ALLOWED_ACTIONS = setOf("allow", "lock", "exit")

    fun sanitizeUpdateUrl(raw: String?): String? {
      val trimmed = raw?.trim().orEmpty()
      if (trimmed.isEmpty()) return null
      return try {
        val u = URL(trimmed)
        if (u.protocol.equals("https", ignoreCase = true) && !u.host.isNullOrBlank()) trimmed
        else null
      } catch (_: Exception) {
        null
      }
    }
  }
}
