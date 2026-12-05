package com.example.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.example.MainActivity
import com.example.R

/**
 * Keeps the built-in Hotspot and HTTP/HTTPS proxy relay alive when the user navigates away
 * from Settings or exits the app UI.
 */
class HotspotForegroundService : Service() {

  override fun onCreate() {
    super.onCreate()
    ensureChannel()
    startForegroundCompat(DEFAULT_HOST, DEFAULT_PORT, "")
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    if (intent?.action == ACTION_STOP) {
      try {
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
      } catch (_: Exception) {
      }
      stopSelf()
      return START_NOT_STICKY
    }
    val host = intent?.getStringExtra(EXTRA_HOST).orEmpty().ifBlank { DEFAULT_HOST }
    val port = intent?.getIntExtra(EXTRA_PORT, DEFAULT_PORT)?.takeIf { it > 0 } ?: DEFAULT_PORT
    val ssid = intent?.getStringExtra(EXTRA_SSID).orEmpty()
    startForegroundCompat(host, port, ssid)
    return START_NOT_STICKY
  }

  override fun onBind(intent: Intent?): IBinder? = null

  private fun startForegroundCompat(host: String, port: Int, ssid: String) {
    val notification = buildNotification(host, port, ssid)
    try {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        startForeground(
          NOTIFICATION_ID,
          notification,
          ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
        )
      } else {
        startForeground(NOTIFICATION_ID, notification)
      }
    } catch (_: Exception) {
    }
  }

  private fun ensureChannel() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      val manager = getSystemService(NotificationManager::class.java)
      val channel =
        NotificationChannel(
            CHANNEL_ID,
            getString(R.string.hotspot_section_title),
            NotificationManager.IMPORTANCE_LOW,
          )
          .apply {
            setShowBadge(false)
            setSound(null, null)
            enableVibration(false)
          }
      manager.createNotificationChannel(channel)
    }
  }

  private fun buildNotification(host: String, port: Int, ssid: String): Notification {
    val openIntent =
      PendingIntent.getActivity(
        this,
        0,
        Intent(this, MainActivity::class.java).apply {
          flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        },
        PendingIntent.FLAG_IMMUTABLE,
      )
    val title =
      if (ssid.isNotBlank()) "$ssid · ${getString(R.string.hotspot_status_active)}"
      else getString(R.string.hotspot_toggle_label)
    val body = getString(R.string.hotspot_proxy_notification_fmt, host, port)
    return NotificationCompat.Builder(this, CHANNEL_ID)
      .setSmallIcon(R.drawable.ic_dns_signal)
      .setContentTitle(title)
      .setContentText(body)
      .setOngoing(true)
      .setSilent(true)
      .setPriority(NotificationCompat.PRIORITY_LOW)
      .setContentIntent(openIntent)
      .build()
  }

  companion object {
    private const val CHANNEL_ID = "wifi_hub_hotspot"
    private const val NOTIFICATION_ID = 3003
    private const val ACTION_START = "com.example.service.HOTSPOT_START"
    private const val ACTION_STOP = "com.example.service.HOTSPOT_STOP"
    private const val EXTRA_HOST = "extra_host"
    private const val EXTRA_PORT = "extra_port"
    private const val EXTRA_SSID = "extra_ssid"
    private const val DEFAULT_HOST = "192.168.49.1"
    private const val DEFAULT_PORT = 8080

    fun start(context: Context, ssid: String, host: String, port: Int) {
      val intent =
        Intent(context, HotspotForegroundService::class.java).apply {
          action = ACTION_START
          putExtra(EXTRA_SSID, ssid)
          putExtra(EXTRA_HOST, host)
          putExtra(EXTRA_PORT, port)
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

    fun stop(context: Context) {
      try {
        context.stopService(Intent(context, HotspotForegroundService::class.java))
      } catch (_: Exception) {
      }
    }
  }
}
