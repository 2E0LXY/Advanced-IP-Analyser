package uk.co.twoe0lxy.ipanalyser.data.servers

import java.io.ByteArrayOutputStream

/** Keeps the first [limit] bytes and remembers whether anything was dropped. */
class BoundedBuffer(private val limit: Int) {
  private val bytes = ByteArrayOutputStream()
  var truncated = false
    private set

  fun write(data: ByteArray, offset: Int = 0, length: Int = data.size) {
    val accepted = minOf(length, limit - bytes.size()).coerceAtLeast(0)
    bytes.write(data, offset, accepted)
    if (accepted < length) truncated = true
  }

  val size: Int get() = bytes.size()

  fun text(): String = bytes.toString(Charsets.UTF_8.name())
}
