package uk.co.twoe0lxy.ipanalyser.data.survey

import kotlin.math.abs
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.roundToInt
import kotlin.math.sin

/** A position in metres in the survey's local frame. +y is "up" on the plan. */
data class Point(val x: Double, val y: Double) {
  operator fun plus(other: Point) = Point(x + other.x, y + other.y)
  operator fun minus(other: Point) = Point(x - other.x, y - other.y)
  operator fun times(factor: Double) = Point(x * factor, y * factor)
  fun distanceTo(other: Point) = hypot(x - other.x, y - other.y)
  val length: Double get() = hypot(x, y)
}

/** A closed room outline, plus the linear loop-closure correction that was applied to the walk. */
data class Outline(val polygon: List<Point>, val closureError: Point, val walked: Double)

object Geometry {
  private const val SIMPLIFY_TOLERANCE = 0.45
  private const val SQUARE_TOLERANCE_DEG = 20.0
  private const val MAX_CORRECTABLE_GAP = 2.5
  const val MIN_AREA = 1.0

  fun pathLength(path: List<Point>): Double = path.zipWithNext { a, b -> a.distanceTo(b) }.sum()

  /** How close to the start the walker must be for the room to close itself. */
  fun closureRadius(walked: Double): Double = (1.0 + (walked - 20.0) * 0.02).coerceIn(1.0, 2.0)

  fun hasReturned(path: List<Point>): Boolean {
    if (path.size < 4) return false
    val start = path.first()
    val walked = pathLength(path)
    return walked >= 5.0 && path.any { it.distanceTo(start) >= 1.5 } &&
      path.last().distanceTo(start) <= closureRadius(walked)
  }

  /**
   * The part of the start/end gap that is dead-reckoning error. Distance still to be walked in the
   * current direction of travel is not error: the closing wall simply covers it. A large gap means
   * the walker closed the room early on purpose, so nothing is corrected.
   */
  fun closureError(path: List<Point>): Point {
    if (path.size < 2) return Point(0.0, 0.0)
    val gap = path.first() - path.last()
    if (gap.length > MAX_CORRECTABLE_GAP) return Point(0.0, 0.0)
    val heading = path.last() - path[maxOf(0, path.size - 4)]
    if (heading.length < 1e-6) return gap
    val direction = heading * (1.0 / heading.length)
    val along = (gap.x * direction.x + gap.y * direction.y).coerceAtLeast(0.0)
    return gap - direction * along
  }

  /** Spread [error] linearly along the path, in proportion to the distance walked. */
  fun distribute(path: List<Point>, error: Point): List<Point> {
    val total = pathLength(path)
    if (total <= 0.0) return path
    var walked = 0.0
    return path.mapIndexed { index, point ->
      if (index > 0) walked += path[index - 1].distanceTo(point)
      point + error * (walked / total)
    }
  }

  fun segmentDistance(p: Point, a: Point, b: Point): Double = p.distanceTo(closestOnSegment(p, a, b))

  private fun closestOnSegment(p: Point, a: Point, b: Point): Point {
    val d = b - a
    val lengthSquared = d.x * d.x + d.y * d.y
    if (lengthSquared <= 0.0) return a
    val t = (((p.x - a.x) * d.x + (p.y - a.y) * d.y) / lengthSquared).coerceIn(0.0, 1.0)
    return a + d * t
  }

  fun closestOnBoundary(p: Point, polygon: List<Point>): Point =
    polygon.indices.map { closestOnSegment(p, polygon[it], polygon[(it + 1) % polygon.size]) }
      .minBy { it.distanceTo(p) }

  private fun douglasPeucker(points: List<Point>, tolerance: Double): List<Point> {
    if (points.size < 3) return points
    var index = 0
    var furthest = 0.0
    for (i in 1 until points.lastIndex) {
      val distance = segmentDistance(points[i], points.first(), points.last())
      if (distance > furthest) { furthest = distance; index = i }
    }
    if (furthest <= tolerance) return listOf(points.first(), points.last())
    return douglasPeucker(points.subList(0, index + 1), tolerance).dropLast(1) +
      douglasPeucker(points.subList(index, points.size), tolerance)
  }

  /** Reduce a closed walk to its corners. */
  fun simplify(ring: List<Point>, tolerance: Double = SIMPLIFY_TOLERANCE): List<Point> {
    if (ring.size < 4) return ring
    val far = ring.indices.maxBy { ring[it].distanceTo(ring.first()) }
    if (far == 0) return listOf(ring.first())
    val first = douglasPeucker(ring.subList(0, far + 1), tolerance)
    val second = douglasPeucker(ring.subList(far, ring.size) + ring.first(), tolerance)
    val corners = (first.dropLast(1) + second.dropLast(1)).toMutableList()
    // The start and the furthest point were forced to be kept; drop them if they are not corners.
    while (corners.size > 3) {
      val candidates = corners.indices.map { i ->
        val previous = corners[(i + corners.size - 1) % corners.size]
        val next = corners[(i + 1) % corners.size]
        i to if (corners[i].distanceTo(next) < 0.5) 0.0 else segmentDistance(corners[i], previous, next)
      }
      val (index, distance) = candidates.minBy { it.second }
      if (distance > tolerance) break
      corners.removeAt(index)
    }
    return corners
  }

  private fun rotate(p: Point, radians: Double) =
    Point(p.x * cos(radians) - p.y * sin(radians), p.x * sin(radians) + p.y * cos(radians))

  /** Angle in radians of the pair of perpendicular axes that best fits the walls. */
  fun dominantAxis(polygon: List<Point>): Double {
    var sine = 0.0
    var cosine = 0.0
    polygon.indices.forEach { i ->
      val edge = polygon[(i + 1) % polygon.size] - polygon[i]
      val angle = atan2(edge.y, edge.x)
      val weight = edge.length * edge.length
      sine += weight * sin(4 * angle)
      cosine += weight * cos(4 * angle)
    }
    return atan2(sine, cosine) / 4
  }

  /** Make walls meet at right angles, or return the input unchanged if the room is not rectilinear. */
  fun square(polygon: List<Point>): List<Point> {
    if (polygon.size < 4) return polygon
    val axis = dominantAxis(polygon)
    val turned = polygon.map { rotate(it, -axis) }
    val n = turned.size
    val horizontal = BooleanArray(n)
    for (i in 0 until n) {
      val edge = turned[(i + 1) % n] - turned[i]
      val degrees = Math.toDegrees(atan2(abs(edge.y), abs(edge.x)))
      horizontal[i] = degrees <= 45.0
      val offAxis = minOf(degrees, 90.0 - degrees)
      if (offAxis > SQUARE_TOLERANCE_DEG && edge.length >= 1.0) return polygon
    }
    val start = (0 until n).firstOrNull { horizontal[it] != horizontal[(it + n - 1) % n] } ?: return polygon
    val runs = mutableListOf<MutableList<Int>>()
    for (step in 0 until n) {
      val i = (start + step) % n
      if (runs.isEmpty() || horizontal[runs.last().last()] != horizontal[i]) runs += mutableListOf(i)
      else runs.last() += i
    }
    if (runs.size < 4 || runs.size % 2 != 0) return polygon
    val lines = runs.map { run ->
      var sum = 0.0
      var weight = 0.0
      run.forEach { i ->
        val a = turned[i]
        val b = turned[(i + 1) % n]
        val length = a.distanceTo(b).coerceAtLeast(1e-6)
        sum += length * if (horizontal[i]) (a.y + b.y) / 2 else (a.x + b.x) / 2
        weight += length
      }
      horizontal[run.first()] to sum / weight
    }
    val squared = lines.indices.map { i ->
      val previous = lines[(i + lines.size - 1) % lines.size]
      val current = lines[i]
      val corner = if (current.first) Point(previous.second, current.second) else Point(current.second, previous.second)
      rotate(corner, axis)
    }
    val ratio = area(squared) / area(polygon)
    return if (ratio in 0.7..1.4 && !selfIntersects(squared)) squared else polygon
  }

  fun area(polygon: List<Point>): Double {
    if (polygon.size < 3) return 0.0
    var twice = 0.0
    polygon.indices.forEach { i ->
      val a = polygon[i]
      val b = polygon[(i + 1) % polygon.size]
      twice += a.x * b.y - b.x * a.y
    }
    return abs(twice) / 2
  }

  fun selfIntersects(polygon: List<Point>): Boolean {
    fun cross(o: Point, a: Point, b: Point) = (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x)
    val n = polygon.size
    for (i in 0 until n) for (j in i + 2 until n) {
      if (i == 0 && j == n - 1) continue
      val a = polygon[i]
      val b = polygon[(i + 1) % n]
      val c = polygon[j]
      val d = polygon[(j + 1) % n]
      if (cross(a, b, c) * cross(a, b, d) < 0 && cross(c, d, a) * cross(c, d, b) < 0) return true
    }
    return false
  }

  fun contains(polygon: List<Point>, p: Point): Boolean {
    var inside = false
    var j = polygon.lastIndex
    for (i in polygon.indices) {
      val a = polygon[i]
      val b = polygon[j]
      if ((a.y > p.y) != (b.y > p.y) && p.x < (b.x - a.x) * (p.y - a.y) / (b.y - a.y) + a.x) inside = !inside
      j = i
    }
    return inside
  }

  /** Width and depth of the room measured along its own walls. */
  fun dimensions(polygon: List<Point>): Pair<Double, Double> {
    val turned = polygon.map { rotate(it, -dominantAxis(polygon)) }
    val width = turned.maxOf { it.x } - turned.minOf { it.x }
    val depth = turned.maxOf { it.y } - turned.minOf { it.y }
    return maxOf(width, depth) to minOf(width, depth)
  }

  fun wallLengths(polygon: List<Point>): List<Double> =
    polygon.indices.map { polygon[it].distanceTo(polygon[(it + 1) % polygon.size]) }

  /** Turn an edge walk into a room outline, or explain why it cannot be one. */
  fun buildOutline(path: List<Point>): Result<Outline> {
    fun reject(message: String) = Result.failure<Outline>(IllegalStateException(message))
    val error = closureError(path)
    val corners = square(simplify(distribute(path, error)))
    val area = area(corners)
    return when {
      corners.size < 3 -> reject("That walk does not enclose a room: fewer than 3 corners were found.")
      area < MIN_AREA -> reject("That walk encloses less than 1 m². Walk right around the edge of the room.")
      selfIntersects(corners) -> reject("The outline crosses itself. Walk around the edge once, without cutting across.")
      else -> Result.success(Outline(corners, error, pathLength(path)))
    }
  }

  fun metres(value: Double): String = "${(value * 10).roundToInt() / 10.0} m"
}
