package uk.co.twoe0lxy.ipanalyser.data.survey

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** A file in the survey folder. [survey] is null when the file could not be read. */
data class StoredSurvey(val id: String, val survey: Survey?)

class SurveyStore(private val directory: File) {
  private fun file(id: String): File {
    require(id.matches(Regex("[A-Za-z0-9_-]{1,64}"))) { "Bad survey id" }
    return File(directory, "$id.json")
  }

  /** Write to a temporary file, then rename over the old copy, so a crash cannot truncate it. */
  fun save(survey: Survey) {
    val target = file(survey.id)
    if (!directory.isDirectory && !directory.mkdirs()) throw IOException("Cannot create the survey folder")
    val temporary = File(directory, "${survey.id}.tmp")
    FileOutputStream(temporary).use {
      it.write(SurveyCodec.encode(survey).toByteArray(Charsets.UTF_8))
      it.fd.sync()
    }
    Files.move(temporary.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
  }

  fun load(id: String): Survey? = runCatching {
    val source = file(id)
    require(source.length() <= MAX_BYTES) { "Survey file too large" }
    SurveyCodec.decode(source.readText(Charsets.UTF_8)).also { require(it.id == id) { "Survey id mismatch" } }
  }.getOrNull()

  fun list(): List<StoredSurvey> =
    directory.listFiles { f -> f.isFile && f.name.endsWith(".json") }.orEmpty()
      .map { it.name.removeSuffix(".json") }
      .filter { it.matches(Regex("[A-Za-z0-9_-]{1,64}")) }
      .map { StoredSurvey(it, load(it)) }
      .sortedByDescending { it.survey?.createdMillis ?: 0L }

  fun delete(id: String): Boolean = file(id).delete()

  private companion object {
    const val MAX_BYTES = 10_000_000L
  }
}
