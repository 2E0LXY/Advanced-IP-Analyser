package uk.co.twoe0lxy.ipanalyser.data.survey

import java.util.Random
import kotlin.math.PI
import kotlin.math.sin
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SensorAndSignalTest {
  private fun count(seconds: Int, signal: (Double) -> Double): Int {
    val detector = StepDetector()
    return (0 until seconds * 50).count { i ->
      val t = i / 50.0
      detector.add(0f, 0f, signal(t).toFloat(), 1_000_000_000L + i * 20_000_000L)
    }
  }

  @Test fun countsATwoHertzWalk() {
    assertEquals(20.0, count(10) { 9.81 + 2.0 * sin(2 * PI * 2.0 * it) }.toDouble(), 1.0)
  }

  @Test fun stationaryNoiseIsNotAStep() {
    val random = Random(3)
    assertEquals(0, count(60) { 9.81 + random.nextGaussian() * 0.15 })
    // Nor is a badly calibrated sensor.
    assertEquals(0, count(10) { 10.6 })
  }

  @Test fun headingMeanSurvivesTheWrapAndForgetsOldTurns() {
    val average = HeadingAverage(4)
    listOf(359.0, 1.0, 358.0, 2.0).forEach { average.add(Math.toRadians(it)) }
    assertEquals(0.0, average.mean()!!, 0.01)
    repeat(4) { average.add(PI / 2) }
    assertEquals(PI / 2, average.mean()!!, 1e-9)
  }

  @Test fun headingComesFromTheTopOfThePhone() {
    // Flat, top pointing east: the device y axis maps to world +x.
    assertEquals(PI / 2, Heading.fromRotationMatrix(floatArrayOf(0f, 1f, 0f, -1f, 0f, 0f, 0f, 0f, 1f))!!, 1e-6)
    // Held upright there is no usable direction.
    assertNull(Heading.fromRotationMatrix(floatArrayOf(1f, 0f, 0f, 0f, 0f, -1f, 0f, 1f, 0f)))
  }

  private fun reading(bssid: String, rssi: Int, micros: Long, ssid: String = "Home") =
    ScanReading(ssid, bssid, rssi, micros)

  @Test fun cachedScanResultsAreNeverRepeated() {
    val filter = ScanFilter(startMicros = 100_000_000)
    val old = reading("aa", -40, 99_000_000)
    val first = reading("aa", -55, 101_000_000)
    val other = reading("bb", -70, 101_000_000)
    val neighbour = reading("cc", -20, 101_000_000, "Elsewhere")
    assertNull(filter.freshest(listOf(old), "Home", 102_000_000))
    assertEquals(first, filter.freshest(listOf(first, other, neighbour), "Home", 102_000_000))
    assertNull(filter.freshest(listOf(first, other), "Home", 103_000_000))
    val later = reading("bb", -68, 140_000_000)
    assertEquals(later, filter.freshest(listOf(first, later), "Home", 141_000_000))
    assertNull(filter.freshest(listOf(reading("dd", -50, 141_000_000)), "Home", 200_000_000))
  }
}
