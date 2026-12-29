@file:Suppress("DEPRECATION")

package uk.co.twoe0lxy.ipanalyser.data.survey

import android.Manifest
import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.net.wifi.WifiManager
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import androidx.core.content.ContextCompat
import androidx.core.location.LocationManagerCompat

/**
 * The phone's sensors, Wi-Fi and location for one active survey. Everything is delivered on the main
 * thread, and nothing stays registered after [stop].
 */
class SurveySources(context: Context, private val events: Events) {
  interface Events {
    fun onHeading(radians: Double)
    fun onStep()
    fun onNorth(bearing: Double)
    fun onAnchor(anchor: Anchor)
    fun onReading(rssi: Int, bssid: String, measuredMicros: Long?)
    fun onSignalStatus(message: String)
  }

  private val app = context.applicationContext
  private val sensors = app.getSystemService(SensorManager::class.java)
  private val wifi = app.getSystemService(WifiManager::class.java)
  private val location = app.getSystemService(LocationManager::class.java)
  private val handler = Handler(Looper.getMainLooper())
  private var running = false
  private var ssid = ""
  private var steps = StepDetector()
  private var filter = ScanFilter(0)
  private var lastScanRequest = 0L
  private var scanning = false
  private var gameHeading: Double? = null
  private var magneticHeading: Double? = null

  private val accelerometer get() = sensors.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
  private val gameRotation get() = sensors.getDefaultSensor(Sensor.TYPE_GAME_ROTATION_VECTOR)
  private val rotation get() = sensors.getDefaultSensor(Sensor.TYPE_ROTATION_VECTOR)

  fun nowMicros(): Long = SystemClock.elapsedRealtimeNanos() / 1000

  /** Why a survey cannot start, or null if it can. */
  fun problem(): String? = when {
    ContextCompat.checkSelfPermission(app, Manifest.permission.ACCESS_FINE_LOCATION) !=
      PackageManager.PERMISSION_GRANTED ->
      "Precise location permission is needed to read Wi-Fi signal. Allow it in Android settings."
    !wifi.isWifiEnabled -> "Wi-Fi is off. Turn it on and try again."
    !LocationManagerCompat.isLocationEnabled(location) ->
      "Location services are off. Android needs them on to report Wi-Fi signal."
    accelerometer == null -> "This phone has no accelerometer, so steps cannot be counted."
    gameRotation == null && rotation == null ->
      "This phone has no rotation sensor, so walking direction cannot be followed."
    else -> null
  }

  private val sensorListener = object : SensorEventListener {
    override fun onSensorChanged(event: SensorEvent) {
      if (event.sensor.type == Sensor.TYPE_ACCELEROMETER) {
        if (steps.add(event.values[0], event.values[1], event.values[2], event.timestamp)) events.onStep()
        return
      }
      val matrix = FloatArray(9)
      SensorManager.getRotationMatrixFromVector(matrix, event.values)
      val heading = Heading.fromRotationMatrix(matrix) ?: return
      val primary = gameRotation ?: rotation
      if (event.sensor.type == primary?.type) {
        gameHeading = heading
        events.onHeading(heading)
      }
      if (event.sensor.type == Sensor.TYPE_ROTATION_VECTOR) magneticHeading = heading
      val game = gameHeading
      val magnetic = magneticHeading
      if (game != null && magnetic != null) {
        events.onNorth(Heading.wrap(game - magnetic))
        magneticHeading = null
        // North is read once; the disturbed magnetometer then plays no further part.
        if (gameRotation != null) rotation?.let { sensors.unregisterListener(this, it) }
      }
    }

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) = Unit
  }

  private val locationListener = object : LocationListener {
    override fun onLocationChanged(location: Location) {
      if (location.hasAccuracy()) {
        events.onAnchor(Anchor(location.latitude, location.longitude, location.accuracy.toDouble()))
      }
    }

    // Android 10 and older call these without providing default implementations.
    override fun onProviderEnabled(provider: String) = Unit
    override fun onProviderDisabled(provider: String) = Unit
    @Deprecated("Required before API 30")
    override fun onStatusChanged(provider: String?, status: Int, extras: Bundle?) = Unit
  }

  private val scanReceiver = object : BroadcastReceiver() {
    @SuppressLint("MissingPermission")
    override fun onReceive(context: Context?, intent: Intent?) {
      if (!running || !scanning) return
      val results = try {
        wifi.scanResults.map { ScanReading(it.SSID.orEmpty(), it.BSSID.orEmpty(), it.level, it.timestamp) }
      } catch (_: SecurityException) {
        events.onSignalStatus("Wi-Fi permission was withdrawn.")
        return
      }
      filter.freshest(results, ssid, nowMicros())?.let { events.onReading(it.rssi, it.bssid, it.timestampMicros) }
    }
  }

  private val poll = object : Runnable {
    override fun run() {
      if (!running) return
      readSignal()
      handler.postDelayed(this, 1000)
    }
  }

  @SuppressLint("MissingPermission")
  private fun readSignal() {
    if (!wifi.isWifiEnabled) return events.onSignalStatus("Wi-Fi is off. No signal is being recorded.")
    if (!LocationManagerCompat.isLocationEnabled(location)) {
      return events.onSignalStatus("Location services are off. No signal is being recorded.")
    }
    val info = wifi.connectionInfo
    if (info != null && info.ssid?.trim('"') == ssid) {
      scanning = false
      if (isValidRssi(info.rssi)) {
        events.onSignalStatus("Connected network: reading every second.")
        events.onReading(info.rssi, info.bssid.orEmpty(), null)
      } else {
        events.onSignalStatus("Waiting for a valid signal reading…")
      }
      return
    }
    scanning = true
    val now = SystemClock.elapsedRealtime()
    if (lastScanRequest == 0L || now - lastScanRequest >= ScanFilter.SCAN_SPACING_MILLIS) {
      lastScanRequest = now
      val accepted = wifi.startScan()
      events.onSignalStatus(
        if (accepted) "Not connected to this network, so readings are slow: pause about 30 s at each spot."
        else "Android refused a scan (throttled). Pause and wait; readings are slow in this mode.",
      )
    }
  }

  @SuppressLint("MissingPermission")
  fun start(network: String) {
    stop()
    running = true
    ssid = network
    steps = StepDetector()
    filter = ScanFilter(nowMicros())
    gameHeading = null
    magneticHeading = null
    // SENSOR_DELAY_GAME stays under the 200 Hz cap that would need another permission.
    listOfNotNull(accelerometer, gameRotation, rotation).forEach {
      sensors.registerListener(sensorListener, it, SensorManager.SENSOR_DELAY_GAME, handler)
    }
    ContextCompat.registerReceiver(app, scanReceiver,
      IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION), ContextCompat.RECEIVER_NOT_EXPORTED)
    listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER).forEach { provider ->
      try {
        if (location.allProviders.contains(provider)) {
          location.requestLocationUpdates(provider, 2000L, 0f, locationListener, Looper.getMainLooper())
        }
      } catch (_: SecurityException) {
        // The anchor is optional; the survey works without it.
      } catch (_: IllegalArgumentException) {
      }
    }
    handler.post(poll)
  }

  fun stop() {
    if (!running) return
    running = false
    handler.removeCallbacks(poll)
    sensors.unregisterListener(sensorListener)
    runCatching { app.unregisterReceiver(scanReceiver) }
    runCatching { location.removeUpdates(locationListener) }
  }
}
