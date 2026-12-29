package uk.co.twoe0lxy.ipanalyser.data.survey

import java.time.Instant
import java.util.Locale

object SurveyCsv {
  /** One row per reading. Location columns appear only when [includeLocation] is chosen. */
  fun export(survey: Survey, includeLocation: Boolean = false): String = buildString {
    val anchor = survey.anchor.takeIf { includeLocation }
    append("SSID,Room,X_m,Y_m,RSSI_dBm,BSSID,Time")
    if (anchor != null) append(",SurveyLatitude,SurveyLongitude,SurveyAccuracy_m")
    appendLine()
    survey.rooms.forEach { room ->
      room.samples.forEach { sample ->
        val cells = mutableListOf(
          cell(survey.ssid), cell(room.name), number(sample.position.x), number(sample.position.y),
          sample.rssi.toString(), cell(sample.bssid), Instant.ofEpochMilli(sample.timeMillis).toString(),
        )
        if (anchor != null) {
          cells += listOf(anchor.latitude.toString(), anchor.longitude.toString(), number(anchor.accuracyMetres))
        }
        appendLine(cells.joinToString(","))
      }
    }
  }

  private fun number(value: Double) = String.format(Locale.ROOT, "%.2f", value)

  private fun cell(value: String): String {
    // SSIDs come from the air; stop spreadsheets treating them as formulas.
    val safe = if (value.isNotEmpty() && value.trimStart().firstOrNull() in setOf('=', '+', '-', '@')) "'$value" else value
    return "\"${safe.replace("\"", "\"\"")}\""
  }
}
