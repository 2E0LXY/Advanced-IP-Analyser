package uk.co.twoe0lxy.ipanalyser.ui.main

import android.app.Application
import android.content.ClipData
import android.content.Intent
import android.graphics.Bitmap
import android.net.wifi.WifiManager
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.FileProvider
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.io.File
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uk.co.twoe0lxy.ipanalyser.data.NetworkScanner
import uk.co.twoe0lxy.ipanalyser.data.survey.Anchor
import uk.co.twoe0lxy.ipanalyser.data.survey.Fix
import uk.co.twoe0lxy.ipanalyser.data.survey.HeadingAverage
import uk.co.twoe0lxy.ipanalyser.data.survey.HeatCell
import uk.co.twoe0lxy.ipanalyser.data.survey.Heatmap
import uk.co.twoe0lxy.ipanalyser.data.survey.Point
import uk.co.twoe0lxy.ipanalyser.data.survey.Reference
import uk.co.twoe0lxy.ipanalyser.data.survey.Room
import uk.co.twoe0lxy.ipanalyser.data.survey.Sample
import uk.co.twoe0lxy.ipanalyser.data.survey.StoredSurvey
import uk.co.twoe0lxy.ipanalyser.data.survey.Stage
import uk.co.twoe0lxy.ipanalyser.data.survey.Survey
import uk.co.twoe0lxy.ipanalyser.data.survey.SurveyCsv
import uk.co.twoe0lxy.ipanalyser.data.survey.SurveySession
import uk.co.twoe0lxy.ipanalyser.data.survey.SurveySources
import uk.co.twoe0lxy.ipanalyser.data.survey.SurveyStore
import uk.co.twoe0lxy.ipanalyser.data.survey.isValidRssi

enum class SurveyScreen { Setup, Active, Results }

data class Hotspot(val ssid: String, val bssid: String, val dbm: Int, val band: String, val accessPoints: Int,
  val connected: Boolean)

/** A snapshot of the running session for the screen. */
data class LiveSurvey(
  val stage: Stage,
  val roomName: String,
  val rooms: List<Room>,
  val path: List<Point>,
  val polygon: List<Point>,
  val samples: List<Point>,
  val position: Point,
  val coverage: Double,
  val canFinish: Boolean,
  val reference: Reference?,
  val needsRealign: Boolean,
  val stepLength: Double,
  val north: Double?,
)

@OptIn(ExperimentalCoroutinesApi::class)
class RoomSurveyViewModel(application: Application) : AndroidViewModel(application), SurveySources.Events {
  private val scanner = NetworkScanner(application)
  private val sources = SurveySources(application, this)
  private val store = SurveyStore(File(application.filesDir, "surveys"))
  private val disk = Dispatchers.IO.limitedParallelism(1)

  var screen by mutableStateOf(SurveyScreen.Setup)
    private set
  var hotspots by mutableStateOf(emptyList<Hotspot>())
    private set
  var scanningHotspots by mutableStateOf(false)
    private set
  var selectedSsid by mutableStateOf("")
  var stepLength by mutableFloatStateOf(0.70f)
  var firstRoomName by mutableStateOf("Room 1")
  var nextRoomName by mutableStateOf("Room 2")
  var message by mutableStateOf("")
  var signalStatus by mutableStateOf("")
    private set
  var lastRssi by mutableStateOf<Int?>(null)
    private set
  var heading by mutableStateOf<Double?>(null)
    private set
  var anchor by mutableStateOf<Anchor?>(null)
    private set
  var live by mutableStateOf<LiveSurvey?>(null)
    private set
  var result by mutableStateOf<Survey?>(null)
    private set
  var heatCells by mutableStateOf(emptyList<List<HeatCell>>())
    private set
  var saved by mutableStateOf(emptyList<StoredSurvey>())
    private set
  var includeLocation by mutableStateOf(false)

  private var session: SurveySession? = null
  private var surveyId = ""
  private var createdMillis = 0L
  private var surveySsid = ""
  private var paused = false
  private val headings = HeadingAverage()
  private var headingPublished = 0L
  /** Recent positions, so a scan result is placed where the phone was when it was measured. */
  private val history = ArrayDeque<Pair<Long, Fix>>()

  init {
    refreshSaved()
  }

  fun refreshSaved() {
    viewModelScope.launch { saved = withContext(disk) { store.list() } }
  }

  @Suppress("DEPRECATION")
  fun scanHotspots() {
    if (scanningHotspots) return
    sources.problem()?.let { message = it; return }
    scanningHotspots = true
    message = ""
    viewModelScope.launch {
      try {
        val wifi = getApplication<Application>().getSystemService(WifiManager::class.java)
        val connected = wifi.connectionInfo?.ssid?.trim('"').orEmpty()
        hotspots = scanner.scanWifi()
          .filter { it.name != "Hidden network" }
          .groupBy { it.name }
          .map { (name, points) ->
            val best = points.maxBy { it.signalDbm }
            val band = when {
              best.frequencyMhz < 3000 -> "2.4 GHz"
              best.frequencyMhz < 5925 -> "5 GHz"
              else -> "6 GHz"
            }
            Hotspot(name, best.bssid, best.signalDbm, band, points.size, name == connected)
          }
          .sortedWith(compareByDescending<Hotspot> { it.connected }.thenByDescending { it.dbm })
        if (hotspots.none { it.ssid == selectedSsid }) {
          selectedSsid = hotspots.firstOrNull { it.connected }?.ssid.orEmpty()
        }
        if (hotspots.isEmpty()) message = "No networks found. Check that location services are on, then scan again."
      } catch (error: IllegalStateException) {
        message = error.message ?: "Scan failed."
      } finally {
        scanningHotspots = false
      }
    }
  }

  fun startSurvey() {
    if (selectedSsid.isBlank()) { message = "Choose the network to map."; return }
    sources.problem()?.let { message = it; return }
    val created = SurveySession(stepLength.toDouble(), firstRoomName)
    session = created
    surveyId = UUID.randomUUID().toString()
    createdMillis = System.currentTimeMillis()
    surveySsid = selectedSsid
    anchor = null
    heading = null
    lastRssi = null
    headings.reset()
    history.clear()
    paused = false
    message = ""
    signalStatus = ""
    includeLocation = false
    nextRoomName = "Room 2"
    screen = SurveyScreen.Active
    created.startTrace(firstRoomName)
    mark()
    publish()
    sources.start(surveySsid)
  }

  private fun publish() {
    val s = session ?: run { live = null; return }
    live = LiveSurvey(
      stage = s.stage, roomName = s.roomName, rooms = s.rooms.toList(), path = s.walkedPath.toList(),
      polygon = s.polygon, samples = s.samples.map { it.position }, position = s.position,
      coverage = if (s.stage == Stage.Fill) s.coverage else 0.0, canFinish = s.canFinishRoom,
      reference = s.reference(), needsRealign = s.needsRealign, stepLength = s.stepLength, north = s.northBearing,
    )
  }

  /** Forget the position history and start again from here. */
  private fun restartHistory() {
    history.clear()
    mark()
  }

  private fun mark() {
    val s = session ?: return
    history.addLast(sources.nowMicros() to s.fix())
    while (history.size > 200) history.removeFirst()
  }

  override fun onHeading(radians: Double) {
    headings.add(radians)
    val now = System.currentTimeMillis()
    if (now - headingPublished >= 200) {
      headingPublished = now
      heading = session?.planHeading(radians)
    }
  }

  override fun onStep() {
    val s = session ?: return
    if (s.stage == Stage.Ready && s.rooms.isEmpty()) return
    val direction = headings.mean() ?: return
    val before = s.stage
    s.onStep(direction)?.let { message = it }
    if (s.stage != before) restartHistory() else mark()
    publish()
  }

  override fun onNorth(bearing: Double) {
    val s = session ?: return
    if (s.northBearing == null && s.rooms.isEmpty() && !s.needsRealign) s.northBearing = bearing
  }

  override fun onAnchor(anchor: Anchor) {
    val current = this.anchor
    if (current == null || anchor.accuracyMetres < current.accuracyMetres) this.anchor = anchor
  }

  override fun onReading(rssi: Int, bssid: String, measuredMicros: Long?) {
    val s = session ?: return
    if (!isValidRssi(rssi)) return
    lastRssi = rssi
    val age = if (measuredMicros == null) 0L else (sources.nowMicros() - measuredMicros) / 1000
    val fix = if (measuredMicros == null) s.fix()
    else history.lastOrNull { it.first <= measuredMicros }?.second ?: return
    val sample = Sample(fix.position, rssi, bssid, System.currentTimeMillis() - age)
    if (s.addSample(sample, fix)) publish()
  }

  override fun onSignalStatus(message: String) {
    signalStatus = message
  }

  fun startRoom() {
    val s = session ?: return
    if (s.stage != Stage.Ready || s.needsRealign) return
    s.startTrace(nextRoomName)
    message = ""
    restartHistory()
    publish()
  }

  fun closeRoom() {
    val s = session ?: return
    if (s.stage != Stage.Trace) return
    message = s.closeRoom().exceptionOrNull()?.message ?: ""
    restartHistory()
    publish()
  }

  fun acceptOutline() {
    val s = session ?: return
    if (s.stage != Stage.Review) return
    s.acceptOutline()
    message = ""
    publish()
  }

  fun redoRoom() {
    val s = session ?: return
    nextRoomName = s.roomName
    s.redoRoom()
    message = ""
    restartHistory()
    publish()
  }

  fun rescale(wall: Int, realLength: Double) {
    val s = session ?: return
    message = if (s.rescale(wall, realLength)) "Survey rescaled to that wall."
    else "Enter a length between a quarter and four times the measured one."
    stepLength = s.stepLength.toFloat().coerceIn(0.4f, 1.0f)
    restartHistory()
    publish()
    if (s.rooms.isNotEmpty()) save()
  }

  fun realign() {
    val s = session ?: return
    val direction = headings.latest ?: run { message = "Hold the phone flat until the arrow appears."; return }
    s.realign(direction)
    heading = s.planHeading(direction)
    message = ""
    restartHistory()
    publish()
  }

  fun nextRoom() {
    val s = session ?: return
    if (!s.canFinishRoom) return
    s.finishRoom()
    nextRoomName = s.roomName
    message = ""
    restartHistory()
    save()
    publish()
  }

  fun complete() {
    val s = session ?: return
    if (s.canFinishRoom) s.finishRoom()
    if (s.rooms.isEmpty()) return
    val survey = save() ?: return
    sources.stop()
    session = null
    live = null
    show(survey)
  }

  private fun save(): Survey? {
    val s = session ?: return null
    val survey = Survey(surveyId, surveySsid, createdMillis, s.stepLength, s.rooms.toList(), anchor, s.northBearing)
    viewModelScope.launch {
      try {
        withContext(disk) { store.save(survey) }
        refreshSaved()
      } catch (error: Exception) {
        message = "Could not save the survey: ${error.message}"
      }
    }
    return survey
  }

  private fun show(survey: Survey) {
    result = survey
    heatCells = emptyList()
    screen = SurveyScreen.Results
    viewModelScope.launch {
      heatCells = withContext(Dispatchers.Default) { survey.rooms.map(Heatmap::cells) }
    }
  }

  fun open(survey: Survey) {
    includeLocation = false
    message = ""
    show(survey)
  }

  fun delete(id: String) {
    viewModelScope.launch {
      if (!withContext(disk) { store.delete(id) }) message = "Could not delete that survey."
      refreshSaved()
    }
  }

  /** Leave the survey or the results and go back to setup. Finished rooms are already saved. */
  fun backToSetup() {
    sources.stop()
    session = null
    live = null
    result = null
    message = ""
    screen = SurveyScreen.Setup
    refreshSaved()
  }

  fun onBackground() {
    val s = session ?: return
    paused = true
    sources.stop()
    if (s.stage != Stage.Ready) nextRoomName = s.roomName
    s.positionLost()
    history.clear()
    headings.reset()
    heading = null
    message = "Position was lost while the app was in the background. Nothing was recorded during that time."
    publish()
  }

  fun onForeground() {
    if (!paused || session == null) return
    paused = false
    sources.problem()?.let { message = it }
    sources.start(surveySsid)
    mark()
  }

  fun sharePng() = share("image/png", "heatmap.png") { survey, file ->
    val bitmap = PlanRenderer.png(survey, survey.rooms.map(Heatmap::cells), includeLocation)
    file.outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    bitmap.recycle()
  }

  fun shareCsv() = share("text/csv", "samples.csv") { survey, file ->
    file.writeText(SurveyCsv.export(survey, includeLocation))
  }

  private fun share(mime: String, name: String, write: (Survey, File) -> Unit) {
    val survey = result ?: return
    val context = getApplication<Application>()
    viewModelScope.launch {
      try {
        val file = withContext(disk) {
          val folder = File(context.cacheDir, "exports").apply { mkdirs() }
          File(folder, name).also { write(survey, it) }
        }
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.exports", file)
        val send = Intent(Intent.ACTION_SEND).apply {
          type = mime
          putExtra(Intent.EXTRA_STREAM, uri)
          clipData = ClipData.newRawUri(name, uri)
          addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(send, "Share $name")
          .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION))
      } catch (error: Exception) {
        message = "Could not share: ${error.message}"
      }
    }
  }

  override fun onCleared() {
    sources.stop()
  }
}
