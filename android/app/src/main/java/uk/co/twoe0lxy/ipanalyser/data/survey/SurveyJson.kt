package uk.co.twoe0lxy.ipanalyser.data.survey

/**
 * A small JSON reader and writer. Android's org.json is only a stub in local unit tests, and the
 * survey file handling needs to be tested.
 */
internal object Json {
  fun write(value: Any?): String = StringBuilder().also { append(it, value) }.toString()

  private fun append(out: StringBuilder, value: Any?) {
    when (value) {
      null -> out.append("null")
      is String -> quote(out, value)
      is Boolean, is Int, is Long -> out.append(value.toString())
      is Double -> out.append(if (value.isFinite()) value.toString() else "null")
      is Map<*, *> -> {
        out.append('{')
        value.entries.forEachIndexed { index, (key, item) ->
          if (index > 0) out.append(',')
          quote(out, key.toString())
          out.append(':')
          append(out, item)
        }
        out.append('}')
      }
      is Iterable<*> -> {
        out.append('[')
        value.forEachIndexed { index, item ->
          if (index > 0) out.append(',')
          append(out, item)
        }
        out.append(']')
      }
      else -> throw IllegalArgumentException("Unsupported JSON value")
    }
  }

  private fun quote(out: StringBuilder, value: String) {
    out.append('"')
    value.forEach { c ->
      when {
        c == '"' || c == '\\' -> out.append('\\').append(c)
        c < ' ' -> out.append("\\u%04x".format(c.code))
        else -> out.append(c)
      }
    }
    out.append('"')
  }

  /** Throws IllegalArgumentException on anything that is not well-formed JSON. */
  fun parse(text: String): Any? {
    val reader = Reader(text)
    val value = reader.value(0)
    reader.space()
    require(reader.index == text.length) { "Unexpected data after JSON value" }
    return value
  }

  private class Reader(val text: String) {
    var index = 0

    fun space() {
      while (index < text.length && text[index].isWhitespace()) index++
    }

    private fun peek(): Char {
      space()
      require(index < text.length) { "Unexpected end of JSON" }
      return text[index]
    }

    private fun expect(c: Char) {
      require(peek() == c) { "Expected $c" }
      index++
    }

    fun value(depth: Int): Any? {
      require(depth < 16) { "JSON nested too deeply" }
      return when (peek()) {
        '{' -> {
          index++
          val map = LinkedHashMap<String, Any?>()
          if (peek() == '}') index++
          else while (true) {
            val key = string()
            expect(':')
            map[key] = value(depth + 1)
            if (peek() == ',') { index++; continue }
            expect('}')
            break
          }
          map
        }
        '[' -> {
          index++
          val list = ArrayList<Any?>()
          if (peek() == ']') index++
          else while (true) {
            list += value(depth + 1)
            if (peek() == ',') { index++; continue }
            expect(']')
            break
          }
          list
        }
        '"' -> string()
        else -> literal()
      }
    }

    private fun string(): String {
      expect('"')
      val out = StringBuilder()
      while (true) {
        require(index < text.length) { "Unterminated string" }
        val c = text[index++]
        if (c == '"') return out.toString()
        if (c != '\\') { out.append(c); continue }
        require(index < text.length) { "Unterminated escape" }
        when (val escaped = text[index++]) {
          '"', '\\', '/' -> out.append(escaped)
          'b' -> out.append('\b')
          'f' -> out.append('\u000c')
          'n' -> out.append('\n')
          'r' -> out.append('\r')
          't' -> out.append('\t')
          'u' -> {
            require(index + 4 <= text.length) { "Bad unicode escape" }
            out.append(text.substring(index, index + 4).toInt(16).toChar())
            index += 4
          }
          else -> throw IllegalArgumentException("Bad escape")
        }
      }
    }

    private fun literal(): Any? {
      val start = index
      while (index < text.length && (text[index].isLetterOrDigit() || text[index] in "+-.")) index++
      return when (val token = text.substring(start, index)) {
        "true" -> true
        "false" -> false
        "null" -> null
        else -> requireNotNull(token.toDoubleOrNull()?.takeIf { it.isFinite() }) { "Bad JSON token" }
      }
    }
  }
}

object SurveyCodec {
  private const val VERSION = 1

  fun encode(survey: Survey): String = Json.write(
    mapOf(
      "version" to VERSION,
      "id" to survey.id,
      "ssid" to survey.ssid,
      "created" to survey.createdMillis,
      "stepLength" to survey.stepLength,
      "north" to survey.northBearing,
      "anchor" to survey.anchor?.let {
        mapOf("lat" to it.latitude, "lon" to it.longitude, "accuracy" to it.accuracyMetres)
      },
      "rooms" to survey.rooms.map { room ->
        mapOf(
          "name" to room.name,
          "polygon" to room.polygon.map { listOf(it.x, it.y) },
          "samples" to room.samples.map { listOf(it.position.x, it.position.y, it.rssi, it.bssid, it.timeMillis) },
        )
      },
    ),
  )

  /** Throws IllegalArgumentException if the text is not a complete, sensible survey. */
  fun decode(text: String): Survey {
    val root = map(Json.parse(text))
    require(number(root["version"]).toInt() == VERSION) { "Unsupported survey version" }
    val rooms = list(root["rooms"]).map { entry ->
      val room = map(entry)
      val polygon = list(room["polygon"]).map { corner ->
        val xy = list(corner)
        require(xy.size == 2) { "Bad corner" }
        Point(number(xy[0]), number(xy[1]))
      }
      require(polygon.size in 3..500) { "Bad room outline" }
      require(polygon.all { kotlin.math.abs(it.x) < 10_000 && kotlin.math.abs(it.y) < 10_000 }) { "Room out of range" }
      val samples = list(room["samples"]).map { row ->
        val fields = list(row)
        require(fields.size == 5) { "Bad sample" }
        val rssi = number(fields[2]).toInt()
        require(isValidRssi(rssi)) { "Bad signal value" }
        Sample(Point(number(fields[0]), number(fields[1])), rssi, string(fields[3]), number(fields[4]).toLong())
      }
      Room(string(room["name"]), polygon, samples)
    }
    val anchor = root["anchor"]?.let {
      val a = map(it)
      Anchor(number(a["lat"]), number(a["lon"]), number(a["accuracy"]))
    }
    return Survey(
      id = string(root["id"]),
      ssid = string(root["ssid"]),
      createdMillis = number(root["created"]).toLong(),
      stepLength = number(root["stepLength"]),
      rooms = rooms,
      anchor = anchor,
      northBearing = root["north"]?.let(::number),
    )
  }

  private fun map(value: Any?): Map<*, *> = requireNotNull(value as? Map<*, *>) { "Expected an object" }
  private fun list(value: Any?): List<*> = requireNotNull(value as? List<*>) { "Expected a list" }
  private fun string(value: Any?): String = requireNotNull(value as? String) { "Expected text" }
  private fun number(value: Any?): Double = requireNotNull(value as? Double) { "Expected a number" }
}
