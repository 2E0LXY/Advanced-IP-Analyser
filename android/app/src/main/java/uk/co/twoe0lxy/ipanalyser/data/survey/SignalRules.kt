package uk.co.twoe0lxy.ipanalyser.data.survey

/** A scan result reduced to what the survey needs. [timestampMicros] is time since boot. */
data class ScanReading(val ssid: String, val bssid: String, val rssi: Int, val timestampMicros: Long)

/**
 * Android hands out cached scan results. A reading counts only if its access point has been heard
 * since the last one taken from it, and it is recent.
 */
class ScanFilter(private val startMicros: Long) {
  private val seen = mutableMapOf<String, Long>()

  /** The strongest newly measured access point carrying [ssid], or null if there is nothing new. */
  fun freshest(results: List<ScanReading>, ssid: String, nowMicros: Long): ScanReading? {
    val fresh = results.filter {
      it.ssid == ssid && isValidRssi(it.rssi) && it.timestampMicros >= startMicros &&
        nowMicros - it.timestampMicros <= MAX_AGE_MICROS && it.timestampMicros > (seen[it.bssid] ?: -1L)
    }
    fresh.forEach { seen[it.bssid] = it.timestampMicros }
    return fresh.maxByOrNull { it.rssi }
  }

  companion object {
    const val MAX_AGE_MICROS = 15_000_000L
    /** Android allows four foreground scans in two minutes. */
    const val SCAN_SPACING_MILLIS = 31_000L
  }
}
