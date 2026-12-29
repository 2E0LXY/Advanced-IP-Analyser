package uk.co.twoe0lxy.ipanalyser.data.survey

/** One measured signal reading at a dead-reckoned position. */
data class Sample(val position: Point, val rssi: Int, val bssid: String, val timeMillis: Long)

data class Room(val name: String, val polygon: List<Point>, val samples: List<Sample>)

/** A coarse GPS/network fix for the survey as a whole. It never positions anything indoors. */
data class Anchor(val latitude: Double, val longitude: Double, val accuracyMetres: Double)

data class Survey(
  val id: String,
  val ssid: String,
  val createdMillis: Long,
  val stepLength: Double,
  val rooms: List<Room>,
  val anchor: Anchor? = null,
  /** Bearing of magnetic north in the local frame (radians), approximate. */
  val northBearing: Double? = null,
)

fun isValidRssi(rssi: Int): Boolean = rssi in -126..-1

object Coverage {
  private const val REACH = 1.0

  /** Fraction (0..1) of grid cells inside the room that lie within about 1 m of a visited point. */
  fun fraction(polygon: List<Point>, visited: List<Point>): Double {
    if (polygon.size < 3) return 0.0
    var cells = cellCentres(polygon, 1.0)
    if (cells.size < 4) cells = cellCentres(polygon, 0.5)
    if (cells.isEmpty()) return 0.0
    return cells.count { cell -> visited.any { it.distanceTo(cell) <= REACH } }.toDouble() / cells.size
  }

  private fun cellCentres(polygon: List<Point>, size: Double): List<Point> {
    val cells = mutableListOf<Point>()
    var y = polygon.minOf { it.y } + size / 2
    while (y < polygon.maxOf { it.y }) {
      var x = polygon.minOf { it.x } + size / 2
      while (x < polygon.maxOf { it.x }) {
        val centre = Point(x, y)
        if (Geometry.contains(polygon, centre)) cells += centre
        x += size
      }
      y += size
    }
    return cells
  }
}
