package uk.co.twoe0lxy.ipanalyser.data.survey

import java.util.Random
import kotlin.math.PI
import kotlin.math.abs
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

private const val NORTH = 0.0
private const val EAST = PI / 2
private const val SOUTH = PI
private const val WEST = -PI / 2

/** Walk the legs (heading to metres), with per-step noise and steadily accumulating drift. */
internal fun walk(session: SurveySession, legs: List<Pair<Double, Double>>, noiseDegrees: Double = 0.0,
  driftDegrees: Double = 0.0, offset: Double = 0.0, seed: Long = 7) {
  val random = Random(seed)
  val total = legs.sumOf { Math.round(it.second / session.stepLength).toInt() }
  var step = 0
  for ((heading, metres) in legs) {
    repeat(Math.round(metres / session.stepLength).toInt()) {
      if (session.stage != Stage.Trace && session.stage != Stage.Fill) return
      val error = random.nextGaussian() * noiseDegrees + driftDegrees * step++ / total
      session.onStep(heading + offset + Math.toRadians(error))
    }
  }
}

internal fun rectangle(width: Double, depth: Double) =
  listOf(NORTH to depth, EAST to width, SOUTH to depth, WEST to width)

class TraceTest {
  private fun assertRightAngles(polygon: List<Point>) {
    polygon.indices.forEach { i ->
      val a = polygon[(i + 1) % polygon.size] - polygon[i]
      val b = polygon[(i + 2) % polygon.size] - polygon[(i + 1) % polygon.size]
      assertEquals(0.0, (a.x * b.x + a.y * b.y) / (a.length * b.length), 0.02)
    }
  }

  @Test fun noisyDriftingRectangleClosesItselfWithFourCorners() {
    for (seed in 1L..20L) {
      val session = SurveySession(0.5, "Lounge").apply { startTrace("Lounge") }
      walk(session, rectangle(5.0, 4.0), noiseDegrees = 5.0, driftDegrees = 8.0, offset = 0.6, seed = seed)
      assertEquals("seed $seed", Stage.Review, session.stage)
      assertEquals("seed $seed ${session.polygon}", 4, session.polygon.size)
      val (width, depth) = Geometry.dimensions(session.polygon)
      assertEquals("seed $seed", 5.0, width, 0.6)
      assertEquals("seed $seed", 4.0, depth, 0.6)
      assertRightAngles(session.polygon)
    }
  }

  @Test fun defaultStepLengthRectangle() {
    val session = SurveySession(0.7, "A").apply { startTrace("A") }
    walk(session, rectangle(5.6, 4.2), noiseDegrees = 3.0, driftDegrees = 5.0)
    assertEquals(Stage.Review, session.stage)
    assertEquals(4, session.polygon.size)
    assertEquals(5.6 * 4.2, Geometry.area(session.polygon), 4.0)
  }

  @Test fun lShapedRoomKeepsSixCorners() {
    val session = SurveySession(0.5, "L").apply { startTrace("L") }
    val legs = listOf(NORTH to 6.0, EAST to 3.0, SOUTH to 3.0, EAST to 3.0, SOUTH to 3.0, WEST to 6.0)
    walk(session, legs, noiseDegrees = 3.0, driftDegrees = 4.0)
    assertEquals(Stage.Review, session.stage)
    assertEquals(session.polygon.toString(), 6, session.polygon.size)
    assertEquals(27.0, Geometry.area(session.polygon), 3.0)
    assertRightAngles(session.polygon)
  }

  @Test fun doesNotCloseBeforeTheWalkerComesBack() {
    val session = SurveySession(0.5, "A").apply { startTrace("A") }
    walk(session, rectangle(5.0, 4.0).take(3))
    assertEquals(Stage.Trace, session.stage)
    // Pacing about near the start is too short to be a room.
    val pacing = SurveySession(0.5, "B").apply { startTrace("B") }
    walk(pacing, listOf(NORTH to 1.0, SOUTH to 1.0, NORTH to 1.0, SOUTH to 1.0, NORTH to 1.0, SOUTH to 1.0))
    assertEquals(Stage.Trace, pacing.stage)
    // Straight out and back encloses nothing, so it carries on instead of closing.
    val line = SurveySession(0.5, "C").apply { startTrace("C") }
    walk(line, listOf(NORTH to 4.0, SOUTH to 4.0))
    assertEquals(Stage.Trace, line.stage)
    assertTrue(line.closeRoom().exceptionOrNull()!!.message!!.isNotBlank())
  }

  @Test fun closingEarlyByButtonDrawsTheMissingWallWithoutBending() {
    val session = SurveySession(0.5, "A").apply { startTrace("A") }
    walk(session, rectangle(5.0, 4.0).take(3))
    assertTrue(session.closeRoom().isSuccess)
    assertEquals(4, session.polygon.size)
    assertEquals(20.0, Geometry.area(session.polygon), 0.5)
  }

  @Test fun closureErrorIsSpreadLinearly() {
    val path = listOf(Point(0.0, 0.0), Point(10.0, 0.0), Point(10.0, 10.0))
    val fixed = Geometry.distribute(path, Point(-2.0, 0.0))
    assertEquals(Point(0.0, 0.0), fixed[0])
    assertEquals(9.0, fixed[1].x, 1e-9)
    assertEquals(8.0, fixed[2].x, 1e-9)
    // Sideways drift is error; ground still to be covered in the direction of travel is not.
    val returning = listOf(Point(0.0, 0.0), Point(0.0, 4.0), Point(4.0, 4.0), Point(4.0, 0.3),
      Point(3.0, 0.3), Point(2.0, 0.3), Point(1.0, 0.3))
    val error = Geometry.closureError(returning)
    assertEquals(0.0, error.x, 1e-9)
    assertEquals(-0.3, error.y, 1e-9)
  }

  @Test fun skewedRoomIsNotForcedSquare() {
    val triangleIsh = listOf(Point(0.0, 0.0), Point(5.0, 0.0), Point(7.0, 4.0), Point(1.0, 3.0))
    assertEquals(triangleIsh, Geometry.square(triangleIsh))
  }

  @Test fun coverageCountsCellsNearTheWalk() {
    val room = listOf(Point(0.0, 0.0), Point(10.0, 0.0), Point(10.0, 10.0), Point(0.0, 10.0))
    assertEquals(0.0, Coverage.fraction(room, emptyList()), 0.0)
    val everywhere = (0..10).flatMap { x -> (0..10).map { y -> Point(x.toDouble(), y.toDouble()) } }
    assertEquals(1.0, Coverage.fraction(room, everywhere), 1e-9)
    val bottomRow = (0..20).map { Point(it / 2.0, 0.5) }
    assertEquals(0.2, Coverage.fraction(room, bottomRow), 0.051)
  }

  @Test fun pointInPolygonHandlesTheNotchOfAnL() {
    val l = listOf(Point(0.0, 0.0), Point(6.0, 0.0), Point(6.0, 3.0), Point(3.0, 3.0), Point(3.0, 6.0), Point(0.0, 6.0))
    assertTrue(Geometry.contains(l, Point(1.0, 5.0)))
    assertFalse(Geometry.contains(l, Point(5.0, 5.0)))
    assertEquals(27.0, Geometry.area(l), 1e-9)
  }

  @Test fun roomsShareOneFrameAndRescaleTogether() {
    val session = SurveySession(0.5, "A").apply { startTrace("A") }
    walk(session, rectangle(5.0, 4.0))
    session.acceptOutline()
    repeat(3) { assertTrue(session.addSample(Sample(Point(0.0, 0.0), -50, "aa", it.toLong()))) }
    session.finishRoom()
    val firstArea = Geometry.area(session.rooms[0].polygon)
    repeat(20) { session.onStep(EAST) }
    session.startTrace("B")
    walk(session, rectangle(3.0, 3.0))
    assertEquals(Stage.Review, session.stage)
    assertTrue(session.polygon.minOf { it.x } > session.rooms[0].polygon.maxOf { it.x })

    val wall = Geometry.wallLengths(session.polygon)[0]
    val gapBefore = session.polygon.minOf { it.x }
    assertTrue(session.rescale(0, wall * 2))
    assertEquals(1.0, session.stepLength, 1e-9)
    assertEquals(wall * 2, Geometry.wallLengths(session.polygon)[0], 1e-9)
    assertEquals(firstArea * 4, Geometry.area(session.rooms[0].polygon), 1e-6)
    assertEquals(gapBefore * 2, session.polygon.minOf { it.x }, 1e-9)
    assertFalse(session.rescale(0, 1000.0))
    assertFalse(session.rescale(9, 1.0))
  }

  @Test fun lostPositionBlocksRecordingUntilRealigned() {
    val session = SurveySession(0.5, "A").apply { startTrace("A") }
    walk(session, rectangle(5.0, 4.0))
    session.acceptOutline()
    session.positionLost()
    assertTrue(session.needsRealign)
    val where = session.position
    session.onStep(NORTH)
    assertEquals(where, session.position)
    assertFalse(session.addSample(Sample(where, -50, "aa", 0)))
    // The sensor's zero has moved by a right angle; realigning absorbs it.
    val reference = session.reference()!!
    val raw = Heading.bearing(reference.corner, reference.towards) + PI / 2
    session.realign(raw)
    assertEquals(reference.corner, session.position)
    session.onStep(raw)
    assertTrue(session.position.distanceTo(Heading.advance(reference.corner,
      Heading.bearing(reference.corner, reference.towards), 0.5)) < 1e-9)
    assertTrue(abs(Heading.wrap(session.planHeading(raw) - Heading.bearing(reference.corner, reference.towards))) < 1e-9)
  }

  @Test fun losingPositionMidOutlineDiscardsThatOutline() {
    val session = SurveySession(0.5, "A").apply { startTrace("A") }
    walk(session, rectangle(5.0, 4.0).take(2))
    session.positionLost()
    assertEquals(Stage.Ready, session.stage)
    assertFalse(session.needsRealign)
    assertTrue(session.walkedPath.isEmpty())
  }

  @Test fun finishingNeedsThreeReadingsAndFarOutsideOnesAreDropped() {
    val session = SurveySession(0.5, "A").apply { startTrace("A") }
    walk(session, rectangle(5.0, 4.0))
    session.acceptOutline()
    repeat(2) { session.addSample(Sample(Point(0.0, 0.0), -50, "aa", 0)) }
    assertFalse(session.canFinishRoom)
    assertFalse(session.addSample(Sample(Point(0.0, 0.0), -127, "aa", 0)))
    assertFalse(session.addSample(Sample(Point(0.0, 0.0), -50, "aa", 0), Fix(Point(40.0, 40.0), 0.0)))
    session.addSample(Sample(Point(0.0, 0.0), -60, "aa", 0))
    assertTrue(session.canFinishRoom)
  }
}
