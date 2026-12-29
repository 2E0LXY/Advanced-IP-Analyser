package uk.co.twoe0lxy.ipanalyser.data.survey

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class HeatmapStoreTest {
  @get:Rule val folder = TemporaryFolder()

  private fun square(left: Double, size: Double) =
    listOf(Point(left, 0.0), Point(left + size, 0.0), Point(left + size, size), Point(left, size))

  private fun sample(x: Double, y: Double, rssi: Int) = Sample(Point(x, y), rssi, "aa:bb", 1_700_000_000_000)

  private val survey = Survey(
    id = "abc-123", ssid = "=HYPERLINK(\"x\")", createdMillis = 1_700_000_000_000, stepLength = 0.7,
    rooms = listOf(Room("Kitchen \"main\"\n\\ é", square(0.0, 4.0), listOf(sample(1.0, 1.0, -48)))),
    anchor = Anchor(53.68251, -1.49768, 12.5), northBearing = 0.25,
  )

  @Test fun interpolationStaysWithinTheReadings() {
    val samples = listOf(sample(0.0, 0.0, -80), sample(2.0, 0.0, -40), sample(1.0, 2.0, -60))
    Heatmap.cells(Room("A", square(0.0, 2.0), samples)).forEach { assertTrue(it.dbm!! in -80.0..-40.0) }
    assertEquals(-40.0, Heatmap.interpolate(Point(2.0, 0.0), samples)!!, 1.0)
  }

  @Test fun farFromAnyReadingIsNotMeasured() {
    val cells = Heatmap.cells(Room("A", square(0.0, 10.0), listOf(sample(0.5, 0.5, -50))))
    cells.forEach {
      val measured = Point(it.x, it.y).distanceTo(Point(0.5, 0.5)) <= Heatmap.MAX_DISTANCE
      assertEquals(measured, it.dbm != null)
    }
    assertTrue(cells.any { it.dbm == null })
    assertTrue(Heatmap.cells(Room("B", square(0.0, 3.0), emptyList())).all { it.dbm == null })
  }

  @Test fun neighbouringRoomsDoNotBleed() {
    val strong = Room("A", square(0.0, 3.0), listOf(sample(2.9, 1.5, -35)))
    val weak = Room("B", square(3.0, 3.0), listOf(sample(3.1, 1.5, -85)))
    val measured = Heatmap.cells(strong).mapNotNull { it.dbm }
    assertTrue(measured.isNotEmpty())
    measured.forEach { assertEquals(-35.0, it, 1e-9) }
    Heatmap.cells(weak).forEach { if (it.dbm != null) assertEquals(-85.0, it.dbm, 1e-9) }
    assertEquals(-85, Heatmap.weakest(listOf(strong, weak))!!.rssi)
    assertEquals(RoomStats(1, -35, -35, -35), Heatmap.stats(strong.samples))
  }

  @Test fun colourRunsFromRedToGreen() {
    fun red(c: Int) = c shr 16 and 255
    fun green(c: Int) = c shr 8 and 255
    assertTrue(red(Heatmap.colour(-95.0)) > green(Heatmap.colour(-95.0)))
    assertTrue(green(Heatmap.colour(-30.0)) > red(Heatmap.colour(-30.0)))
  }

  @Test fun jsonRoundTrip() {
    assertEquals(survey, SurveyCodec.decode(SurveyCodec.encode(survey)))
    val bare = survey.copy(anchor = null, northBearing = null)
    assertEquals(bare, SurveyCodec.decode(SurveyCodec.encode(bare)))
  }

  @Test fun savesAtomicallyListsAndDeletes() {
    val store = SurveyStore(File(folder.root, "surveys"))
    store.save(survey)
    store.save(survey.copy(stepLength = 0.6))
    assertEquals(0.6, store.load(survey.id)!!.stepLength, 0.0)
    assertEquals(listOf("abc-123.json"), File(folder.root, "surveys").list()!!.toList())
    assertTrue(store.delete(survey.id))
    assertTrue(store.list().isEmpty())
  }

  @Test fun corruptedFilesAreReportedNotCrashed() {
    val directory = folder.newFolder("surveys")
    val store = SurveyStore(directory)
    val good = SurveyCodec.encode(survey)
    val broken = listOf("", "not json", good.take(good.length / 2), "[]", "{\"version\":1}",
      good.replace("-48", "5"), "[".repeat(100_000), good.replace("\"rooms\":[", "\"rooms\":[7,"))
    broken.forEachIndexed { index, text -> File(directory, "bad$index.json").writeText(text) }
    store.save(survey)
    val listed = store.list()
    assertEquals(broken.size + 1, listed.size)
    assertNotNull(listed.first { it.id == survey.id }.survey)
    listed.filter { it.id != survey.id }.forEach { assertNull(it.id, it.survey) }
    assertNull(store.load("../escape"))
  }

  @Test fun csvGuardsFormulasAndOmitsLocationByDefault() {
    val csv = SurveyCsv.export(survey)
    assertTrue(csv.contains("\"'=HYPERLINK(\"\"x\"\")\""))
    assertTrue(csv.contains(",1.00,1.00,-48,"))
    assertFalse(csv.contains("53.68"))
    assertFalse(csv.contains("Latitude"))
    val located = SurveyCsv.export(survey, includeLocation = true)
    assertTrue(located.contains("SurveyLatitude"))
    assertTrue(located.contains("53.68251,-1.49768,12.50"))
  }
}
