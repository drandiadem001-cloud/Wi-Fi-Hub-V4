package com.example.data.wifi

import android.net.Network
import com.example.domain.model.ConnectResult
import kotlinx.coroutines.CancellationException

sealed interface ConnectionEvent {
  data class Connected(val network: Network) : ConnectionEvent

  data object Unavailable : ConnectionEvent

  data object LostDuringConnect : ConnectionEvent

  data object Timeout : ConnectionEvent

  data object ExplicitCancel : ConnectionEvent
}

object ConnectResultMapper {

  fun map(event: ConnectionEvent): ConnectResult =
    when (event) {
      is ConnectionEvent.Connected -> ConnectResult.Success(event.network)
      ConnectionEvent.Unavailable,
      ConnectionEvent.LostDuringConnect,
      ConnectionEvent.Timeout -> ConnectResult.Failed
      ConnectionEvent.ExplicitCancel -> ConnectResult.Cancelled
    }

  fun mapThrowable(throwable: Throwable): ConnectResult =
    when (throwable) {
      is CancellationException -> ConnectResult.Cancelled
      else -> ConnectResult.Failed
    }
}
