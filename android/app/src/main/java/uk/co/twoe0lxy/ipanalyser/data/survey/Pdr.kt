package uk.co.twoe0lxy.ipanalyser.data.survey

import kotlin.math.PI
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Pedestrian step detector on the accelerometer magnitude. Gravity is tracked with a slow low-pass
 * filter and removed; a fast low-pass removes jitter. A step is a rise through [HIGH], and the
 * signal must fall below [LOW] before the next one can count.
 */
class StepDetector {
  private var gravity = 0.0
  private var smooth = 0.0
  private var lastNanos = 0L
  private var lastStepNanos = 0L
  private var armed = true
  private var started = false

  /** Feed one accelerometer reading in m/s²; returns true when it completes a step. */
  fun add(x: Float, y: Float, z: Float, timestampNanos: Long): Boolean {
    val magnitude = sqrt((x * x + y * y + z * z).toDouble())
    val seconds = (timestampNanos - lastNanos) / 1e9
    lastNanos = timestampNanos
    if (!started || seconds <= 0.0 || seconds > 0.5) {
      started = true
      gravity = magnitude
      smooth = 0.0
      armed = true
      return false
    }
    gravity += seconds / (GRAVITY_SECONDS + seconds) * (magnitude - gravity)
    smooth += seconds / (SMOOTH_SECONDS + seconds) * (magnitude - gravity - smooth)
    if (armed && smooth > HIGH) {
      armed = false
      if (lastStepNanos == 0L || timestampNanos - lastStepNanos >= MIN_STEP_NANOS) {
        lastStepNanos = timestampNanos
        return true
      }
    } else if (!armed && smooth < LOW) {
      armed = true
    }
    return false
  }

  private companion object {
    const val GRAVITY_SECONDS = 1.5
    const val SMOOTH_SECONDS = 0.05
    const val HIGH = 0.9
    const val LOW = 0.2
    const val MIN_STEP_NANOS = 280_000_000L
  }
}

object Heading {
  /**
   * Compass-style angle (radians, clockwise from +y) of the top of the phone, from a row-major 3x3
   * device-to-world rotation matrix. Returns null when the phone is too upright to tell.
   */
  fun fromRotationMatrix(r: FloatArray): Double? {
    val east = r[1].toDouble()
    val north = r[4].toDouble()
    if (hypot(east, north) < 0.35) return null
    return atan2(east, north)
  }

  fun wrap(radians: Double): Double = atan2(sin(radians), cos(radians))

  fun bearing(from: Point, to: Point): Double = atan2(to.x - from.x, to.y - from.y)

  fun advance(position: Point, heading: Double, metres: Double): Point =
    Point(position.x + metres * sin(heading), position.y + metres * cos(heading))

  fun degrees(radians: Double): Double = (radians * 180 / PI + 360) % 360
}

/**
 * Circular mean of the last few headings, so that the 359°/0° wrap is harmless and a turn made while
 * standing still does not linger.
 */
class HeadingAverage(private val window: Int = 20) {
  private val recent = ArrayDeque<Double>()
  val latest: Double? get() = recent.lastOrNull()

  fun add(radians: Double) {
    recent.addLast(radians)
    while (recent.size > window) recent.removeFirst()
  }

  fun mean(): Double? {
    val sine = recent.sumOf { sin(it) }
    val cosine = recent.sumOf { cos(it) }
    return if (hypot(sine, cosine) > 1e-6) atan2(sine, cosine) else latest
  }

  fun reset() = recent.clear()
}
