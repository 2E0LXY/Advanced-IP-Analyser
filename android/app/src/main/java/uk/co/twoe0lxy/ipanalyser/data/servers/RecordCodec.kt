package uk.co.twoe0lxy.ipanalyser.data.servers

import java.util.Base64

/** A small text format: one `key=base64(value)` line per field, records separated by blank lines. */
object RecordCodec {
  fun encode(records: List<Map<String, String>>): String = records.joinToString("\n") { record ->
    record.entries.joinToString("") { (key, value) ->
      "$key=${Base64.getEncoder().encodeToString(value.toByteArray(Charsets.UTF_8))}\n"
    }
  }

  fun decode(text: String): List<Map<String, String>> {
    val records = mutableListOf<Map<String, String>>()
    var current = linkedMapOf<String, String>()
    fun finish() {
      if (current.isNotEmpty()) records += current
      current = linkedMapOf()
    }
    text.lineSequence().forEach { line ->
      if (line.isBlank()) finish()
      else {
        val split = line.indexOf('=')
        if (split > 0) {
          runCatching { String(Base64.getDecoder().decode(line.substring(split + 1).trim()), Charsets.UTF_8) }
            .onSuccess { current[line.substring(0, split)] = it }
        }
      }
    }
    finish()
    return records
  }
}
