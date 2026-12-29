package uk.co.twoe0lxy.ipanalyser.data.survey

enum class Stage {
  /** Waiting for the walker to stand in a corner of the next room and press Start. */
  Ready,
  Trace,
  Review,
  Fill,
}

/** Where the walker must stand and which way to point to recover a lost position. */
data class Reference(val roomName: String, val corner: Point, val towards: Point)

/** A position as it was at a moment in time, so that a late scan result lands where it was measured. */
data class Fix(val position: Point, val walked: Double)

/**
 * The room-by-room survey flow. Android-free: it is fed steps, headings and signal readings. All
 * rooms share one coordinate frame.
 */
class SurveySession(stepLength: Double, firstRoomName: String) {
  var stepLength = stepLength
    private set
  var stage = Stage.Ready
    private set
  var roomName = firstRoomName
  var position = Point(0.0, 0.0)
    private set
  var needsRealign = false
    private set
  var northBearing: Double? = null

  private var headingOffset = 0.0
  private val finished = mutableListOf<Room>()
  val rooms: List<Room> get() = finished
  private val path = mutableListOf<Point>()
  val walkedPath: List<Point> get() = path
  private var polygonPoints = emptyList<Point>()
  val polygon: List<Point> get() = polygonPoints
  private var traceSamples = mutableListOf<Pair<Sample, Double>>()
  private var roomSamples = mutableListOf<Sample>()
  val samples: List<Sample>
    get() = if (stage == Stage.Trace) traceSamples.map { it.first } else roomSamples

  val coverage: Double
    get() = Coverage.fraction(polygonPoints, path + roomSamples.map { it.position })
  val canFinishRoom: Boolean get() = stage == Stage.Fill && roomSamples.size >= MIN_SAMPLES
  val sampling: Boolean get() = !needsRealign && (stage == Stage.Trace || stage == Stage.Fill)

  fun startTrace(name: String) {
    check(stage == Stage.Ready && !needsRealign)
    roomName = name.trim().take(40).ifBlank { "Room ${finished.size + 1}" }
    clearRoom()
    path += position
    stage = Stage.Trace
  }

  /** Apply one detected step. Returns a message if the room closed itself. */
  fun onStep(rawHeading: Double): String? {
    if (needsRealign) return null
    position = Heading.advance(position, planHeading(rawHeading), stepLength)
    when (stage) {
      Stage.Trace -> {
        path += position
        // A walk that does not yet make a sensible room just carries on.
        if (Geometry.hasReturned(path) && closeRoom().isSuccess) return "Room closed. Check the outline."
      }
      Stage.Fill -> path += position
      else -> Unit
    }
    return null
  }

  /** A raw sensor heading expressed in the plan's frame. */
  fun planHeading(rawHeading: Double): Double = Heading.wrap(rawHeading + headingOffset)

  fun fix(): Fix = Fix(position, if (stage == Stage.Trace) Geometry.pathLength(path) else 0.0)

  /** Record a reading. Returns false if it was not used. */
  fun addSample(sample: Sample, at: Fix = fix()): Boolean {
    if (!sampling || !isValidRssi(sample.rssi)) return false
    if (stage == Stage.Trace) {
      traceSamples += sample.copy(position = at.position) to at.walked
      return true
    }
    val placed = intoRoom(at.position) ?: return false
    roomSamples += sample.copy(position = placed)
    return true
  }

  /** Small drift beyond a wall is pulled back to it; anything further out is not trusted. */
  private fun intoRoom(p: Point): Point? {
    if (Geometry.contains(polygonPoints, p)) return p
    val edge = Geometry.closestOnBoundary(p, polygonPoints)
    return if (edge.distanceTo(p) <= MAX_OUTSIDE) edge else null
  }

  fun closeRoom(): Result<Unit> {
    check(stage == Stage.Trace)
    val outline = Geometry.buildOutline(path).getOrElse { return Result.failure(it) }
    polygonPoints = outline.polygon
    val total = outline.walked
    val corrected = Geometry.distribute(path, outline.closureError)
    path.clear()
    path += corrected
    position += outline.closureError
    roomSamples = traceSamples.mapNotNull { (sample, walked) ->
      val moved = sample.position + outline.closureError * (if (total > 0) walked / total else 0.0)
      intoRoom(moved)?.let { sample.copy(position = it) }
    }.toMutableList()
    traceSamples.clear()
    stage = Stage.Review
    return Result.success(Unit)
  }

  fun acceptOutline() {
    check(stage == Stage.Review)
    stage = Stage.Fill
  }

  /** Throw away the current room (outline and readings) and start it again. */
  fun redoRoom() {
    clearRoom()
    stage = Stage.Ready
  }

  fun finishRoom(): Room {
    check(canFinishRoom)
    val room = Room(roomName, polygonPoints, roomSamples.toList())
    finished += room
    clearRoom()
    stage = Stage.Ready
    roomName = "Room ${finished.size + 1}"
    return room
  }

  private fun clearRoom() {
    path.clear()
    polygonPoints = emptyList()
    traceSamples = mutableListOf()
    roomSamples = mutableListOf()
  }

  /** Correct the whole survey, and later steps, from the real length of one wall of this room. */
  fun rescale(wall: Int, realLength: Double): Boolean {
    val current = Geometry.wallLengths(polygonPoints).getOrNull(wall) ?: return false
    if (current <= 0 || !realLength.isFinite()) return false
    val factor = realLength / current
    if (factor !in 0.25..4.0) return false
    stepLength *= factor
    position *= factor
    polygonPoints = polygonPoints.map { it * factor }
    val scaled = path.map { it * factor }
    path.clear()
    path += scaled
    roomSamples = roomSamples.map { it.copy(position = it.position * factor) }.toMutableList()
    val scaledRooms = finished.map { room ->
      room.copy(
        polygon = room.polygon.map { it * factor },
        samples = room.samples.map { it.copy(position = it.position * factor) },
      )
    }
    finished.clear()
    finished += scaledRooms
    return true
  }

  fun reference(): Reference? {
    val (name, outline) = when {
      stage == Stage.Review || stage == Stage.Fill -> roomName to polygonPoints
      finished.isNotEmpty() -> finished.last().name to finished.last().polygon
      else -> return null
    }
    return Reference(name, outline[0], outline[1])
  }

  /** Dead reckoning was interrupted: nothing is recorded until the position is re-established. */
  fun positionLost() {
    if (stage == Stage.Trace) redoRoom()
    if (reference() != null) {
      needsRealign = true
    } else {
      // Nothing to align to yet, so simply start a fresh frame.
      position = Point(0.0, 0.0)
      headingOffset = 0.0
      northBearing = null
    }
  }

  /** The walker is at the reference corner with the phone pointing along the reference wall. */
  fun realign(rawHeading: Double) {
    val reference = reference() ?: return
    headingOffset = Heading.wrap(Heading.bearing(reference.corner, reference.towards) - rawHeading)
    position = reference.corner
    needsRealign = false
  }

  private companion object {
    const val MIN_SAMPLES = 3
    const val MAX_OUTSIDE = 1.5
  }
}
