package uk.co.twoe0lxy.ipanalyser.data.survey

import kotlin.math.ceil
import kotlin.math.roundToInt
import kotlin.math.sqrt

/** One square of a room's grid. [dbm] is null where nothing was measured nearby. */
data class HeatCell(val x: Double, val y: Double, val size: Double, val dbm: Double?)

data class RoomStats(val count: Int, val min: Int, val average: Int, val max: Int)

object Heatmap {
  const val MAX_DISTANCE = 3.0
  const val WEAKEST_DBM = -90
  const val STRONGEST_DBM = -30
  private const val CELL = 0.25
  private const val MAX_CELLS = 20_000

  /** Inverse-distance weighting; null if the nearest reading is more than 3 m away. */
  fun interpolate(at: Point, samples: List<Sample>): Double? {
    var nearest = Double.MAX_VALUE
    var sum = 0.0
    var weights = 0.0
    for (sample in samples) {
      val distance = sample.position.distanceTo(at)
      nearest = minOf(nearest, distance)
      // The floor stops one reading taken exactly here from swamping repeats beside it.
      val weight = 1.0 / maxOf(distance * distance, 0.01)
      sum += weight * sample.rssi
      weights += weight
    }
    if (nearest > MAX_DISTANCE) return null
    return (sum / weights).coerceIn(samples.minOf { it.rssi }.toDouble(), samples.maxOf { it.rssi }.toDouble())
  }

  /** Grid one room using only its own readings, so that nothing bleeds through a wall. */
  fun cells(room: Room): List<HeatCell> {
    if (room.polygon.size < 3) return emptyList()
    val left = room.polygon.minOf { it.x }
    val bottom = room.polygon.minOf { it.y }
    val width = room.polygon.maxOf { it.x } - left
    val height = room.polygon.maxOf { it.y } - bottom
    val size = maxOf(CELL, sqrt(width * height / MAX_CELLS))
    val cells = mutableListOf<HeatCell>()
    for (row in 0 until ceil(height / size).toInt()) {
      for (column in 0 until ceil(width / size).toInt()) {
        val centre = Point(left + (column + 0.5) * size, bottom + (row + 0.5) * size)
        // Keep cells that straddle a wall; drawing clips them to the outline.
        if (Geometry.contains(room.polygon, centre) ||
          Geometry.closestOnBoundary(centre, room.polygon).distanceTo(centre) <= size * 0.71
        ) {
          cells += HeatCell(centre.x, centre.y, size, interpolate(centre, room.samples))
        }
      }
    }
    return cells
  }

  fun stats(samples: List<Sample>): RoomStats? {
    if (samples.isEmpty()) return null
    return RoomStats(samples.size, samples.minOf { it.rssi }, samples.map { it.rssi }.average().roundToInt(),
      samples.maxOf { it.rssi })
  }

  fun weakest(rooms: List<Room>): Sample? = rooms.flatMap { it.samples }.minByOrNull { it.rssi }

  /** ARGB colour: red (weak) through yellow to green (strong). */
  fun colour(dbm: Double): Int {
    val t = ((dbm - WEAKEST_DBM) / (STRONGEST_DBM - WEAKEST_DBM)).coerceIn(0.0, 1.0)
    val red = intArrayOf(220, 50, 47)
    val yellow = intArrayOf(240, 200, 40)
    val green = intArrayOf(40, 180, 90)
    val (from, to, part) = if (t < 0.5) Triple(red, yellow, t * 2) else Triple(yellow, green, t * 2 - 1)
    val mixed = IntArray(3) { (from[it] + (to[it] - from[it]) * part).roundToInt() }
    return (0xFF shl 24) or (mixed[0] shl 16) or (mixed[1] shl 8) or mixed[2]
  }
}
