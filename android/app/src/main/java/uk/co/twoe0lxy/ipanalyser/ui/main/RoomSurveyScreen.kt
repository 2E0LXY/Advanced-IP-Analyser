package uk.co.twoe0lxy.ipanalyser.ui.main

import android.Manifest
import android.content.res.Configuration
import android.graphics.RectF
import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.viewmodel.compose.viewModel
import java.text.DateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.roundToInt
import uk.co.twoe0lxy.ipanalyser.data.survey.Geometry
import uk.co.twoe0lxy.ipanalyser.data.survey.Heatmap
import uk.co.twoe0lxy.ipanalyser.data.survey.Stage
import uk.co.twoe0lxy.ipanalyser.data.survey.StoredSurvey
import uk.co.twoe0lxy.ipanalyser.theme.Orange400

private const val GOOD_COVERAGE = 0.6

@Composable
fun RoomSurveyScreen(
  onClose: () -> Unit,
  modifier: Modifier = Modifier,
  viewModel: RoomSurveyViewModel = viewModel(),
) {
  val activity = LocalActivity.current
  val view = LocalView.current
  val owner = LocalLifecycleOwner.current
  val active = viewModel.screen == SurveyScreen.Active
  var confirmLeave by rememberSaveable { mutableStateOf(false) }

  DisposableEffect(owner) {
    val observer = LifecycleEventObserver { _, event ->
      // Rotation restarts the activity but the sensors carry on in the ViewModel.
      if (event == Lifecycle.Event.ON_STOP && activity?.isChangingConfigurations != true) {
        viewModel.onBackground()
      } else if (event == Lifecycle.Event.ON_START) {
        // The ViewModel remembers whether it paused, even if the screen was rebuilt meanwhile.
        viewModel.onForeground()
      }
    }
    owner.lifecycle.addObserver(observer)
    onDispose {
      owner.lifecycle.removeObserver(observer)
      if (activity?.isChangingConfigurations != true) viewModel.backToSetup()
    }
  }
  DisposableEffect(active) {
    view.keepScreenOn = active
    onDispose { view.keepScreenOn = false }
  }

  fun back() {
    when (viewModel.screen) {
      SurveyScreen.Setup -> onClose()
      SurveyScreen.Results -> viewModel.backToSetup()
      SurveyScreen.Active -> confirmLeave = true
    }
  }
  BackHandler { back() }

  Column(modifier.fillMaxSize().padding(horizontal = 16.dp)) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
      Text("Room survey", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold,
        modifier = Modifier.weight(1f))
      TextButton(onClick = ::back) { Text(if (viewModel.screen == SurveyScreen.Setup) "Close" else "Back") }
    }
    if (viewModel.message.isNotBlank()) {
      Text(viewModel.message, color = Orange400, fontSize = 13.sp, modifier = Modifier.padding(bottom = 6.dp))
    }
    when (viewModel.screen) {
      SurveyScreen.Setup -> Setup(viewModel)
      SurveyScreen.Active -> viewModel.live?.let { live ->
        // In landscape there is not room for everything, so scroll with a fixed-height plan.
        if (LocalConfiguration.current.orientation == Configuration.ORIENTATION_LANDSCAPE) {
          Column(Modifier.verticalScroll(rememberScrollState())) { Active(viewModel, live, Modifier.height(220.dp)) }
        } else {
          Active(viewModel, live, Modifier.weight(1f))
        }
      }
      SurveyScreen.Results -> Results(viewModel)
    }
  }

  if (confirmLeave) {
    Confirm("Leave this survey?", "Finished rooms are saved. The room in progress will be lost.", "Leave",
      onDismiss = { confirmLeave = false }) {
      confirmLeave = false
      viewModel.backToSetup()
    }
  }
}

@Composable
private fun Confirm(title: String, body: String, action: String, onDismiss: () -> Unit, onConfirm: () -> Unit) {
  AlertDialog(
    onDismissRequest = onDismiss,
    title = { Text(title) },
    text = { Text(body) },
    confirmButton = { TextButton(onClick = onConfirm) { Text(action) } },
    dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
  )
}

@Composable
private fun Note(text: String) {
  Text(text, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun Setup(viewModel: RoomSurveyViewModel) {
  var deleting by remember { mutableStateOf<StoredSurvey?>(null) }
  val permissions = remember {
    buildList {
      add(Manifest.permission.ACCESS_COARSE_LOCATION)
      add(Manifest.permission.ACCESS_FINE_LOCATION)
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) add(Manifest.permission.NEARBY_WIFI_DEVICES)
    }.toTypedArray()
  }
  val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
    viewModel.scanHotspots()
  }
  LaunchedEffect(Unit) { if (viewModel.hotspots.isEmpty()) launcher.launch(permissions) }

  Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
    Text("1. Choose the network to map", fontWeight = FontWeight.Bold)
    OutlinedButton(onClick = { launcher.launch(permissions) }, enabled = !viewModel.scanningHotspots,
      modifier = Modifier.fillMaxWidth()) {
      Text(if (viewModel.scanningHotspots) "Scanning…" else "Scan for hotspots")
    }
    viewModel.hotspots.forEach { spot ->
      Row(Modifier.fillMaxWidth().clickable { viewModel.selectedSsid = spot.ssid },
        verticalAlignment = Alignment.CenterVertically) {
        RadioButton(selected = viewModel.selectedSsid == spot.ssid, onClick = { viewModel.selectedSsid = spot.ssid })
        Column(Modifier.weight(1f)) {
          Text(spot.ssid + if (spot.connected) " (connected)" else "", fontSize = 14.sp)
          Note("${spot.bssid} · ${spot.dbm} dBm · ${spot.band}" +
            if (spot.accessPoints > 1) " · ${spot.accessPoints} access points" else "")
        }
      }
    }
    Text("2. Set up", fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 12.dp))
    Text("Step length ${String.format(Locale.UK, "%.2f", viewModel.stepLength)} m", fontSize = 13.sp)
    Slider(value = viewModel.stepLength, onValueChange = { viewModel.stepLength = (it * 20).roundToInt() / 20f },
      valueRange = 0.4f..1.0f)
    OutlinedTextField(viewModel.firstRoomName, { viewModel.firstRoomName = it.take(40) },
      label = { Text("Room name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
    Note("GPS only tags roughly where the survey was; indoors it is 5–20 m out, so rooms are drawn from your steps.")
    Note("Stand in a corner of the room before you press Start.")
    Button(onClick = viewModel::startSurvey, enabled = viewModel.selectedSsid.isNotBlank(),
      modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) { Text("Start") }

    if (viewModel.saved.isNotEmpty()) {
      Text("Saved surveys", fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 16.dp))
      viewModel.saved.forEach { entry ->
        Card(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
          Row(Modifier.padding(start = 12.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
              val survey = entry.survey
              if (survey == null) Text("Unreadable survey file", fontSize = 13.sp)
              else {
                Text(survey.ssid, fontSize = 14.sp)
                Note(DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
                  .format(Date(survey.createdMillis)) + " · rooms: ${survey.rooms.size}")
              }
            }
            entry.survey?.let { TextButton(onClick = { viewModel.open(it) }) { Text("Open") } }
            TextButton(onClick = { deleting = entry }) { Text("Delete") }
          }
        }
      }
    }
  }
  deleting?.let { entry ->
    Confirm("Delete survey?", "This permanently deletes the saved survey. It cannot be undone.", "Delete",
      onDismiss = { deleting = null }) {
      viewModel.delete(entry.id)
      deleting = null
    }
  }
}

@Composable
private fun PlanView(plan: Plan, modifier: Modifier) {
  Canvas(modifier.fillMaxWidth()) {
    drawIntoCanvas {
      PlanRenderer.draw(it.nativeCanvas, RectF(0f, 0f, size.width, size.height), plan, density)
    }
  }
}

@Composable
private fun ColumnScope.Active(viewModel: RoomSurveyViewModel, live: LiveSurvey, planSize: Modifier) {
  var editingWall by remember { mutableStateOf<Int?>(null) }
  val gps = viewModel.anchor?.let { "GPS ±${it.accuracyMetres.roundToInt()} m" } ?: "GPS: no fix yet"
  Note("$gps: location tag only. The plan comes from your steps and phone direction.")
  Note("${live.roomName} · saved rooms: ${live.rooms.size} · readings: ${live.samples.size}" +
    (viewModel.lastRssi?.let { " · $it dBm" } ?: ""))
  if (viewModel.signalStatus.isNotBlank()) Note(viewModel.signalStatus)

  val reference = live.reference
  PlanView(
    Plan(
      rooms = live.rooms,
      path = if (live.stage == Stage.Review) emptyList() else live.path,
      outline = live.polygon,
      samples = live.samples,
      position = if (live.needsRealign) null else live.position,
      heading = viewModel.heading?.takeIf { live.stage != Stage.Ready || live.rooms.isNotEmpty() },
      north = live.north,
      marker = if (live.needsRealign && reference != null) reference.corner to reference.towards else null,
    ),
    planSize,
  )

  if (live.needsRealign && reference != null) {
    Text("Stand at the orange corner of ${reference.roomName}, point the top of the phone along the orange arrow, " +
      "then press I'm there.", fontSize = 13.sp)
    Button(onClick = viewModel::realign, modifier = Modifier.fillMaxWidth()) { Text("I'm there") }
    return
  }
  when (live.stage) {
    Stage.Ready -> {
      Text(if (live.rooms.isEmpty()) "Go to a corner of the room, then press Start."
      else "Walk to a corner of the next room, then press Start.", fontSize = 13.sp)
      OutlinedTextField(viewModel.nextRoomName, { viewModel.nextRoomName = it.take(40) },
        label = { Text("Room name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
      Buttons(
        "Start" to viewModel::startRoom,
        if (live.rooms.isEmpty()) null else "Complete" to viewModel::complete,
      )
    }
    Stage.Trace -> {
      Text("Hold the phone flat in front of you, pointing the way you walk. Start in a corner and walk around " +
        "the edge.", fontSize = 13.sp)
      Buttons("Close room" to viewModel::closeRoom, "Cancel room" to viewModel::redoRoom)
    }
    Stage.Review -> {
      val (width, depth) = Geometry.dimensions(live.polygon)
      Text("${Geometry.metres(width)} × ${Geometry.metres(depth)} · " +
        String.format(Locale.UK, "%.1f m²", Geometry.area(live.polygon)), fontWeight = FontWeight.Bold)
      Walls(live) { editingWall = it }
      Buttons("Use this room" to viewModel::acceptOutline, "Redo outline" to viewModel::redoRoom)
    }
    Stage.Fill -> {
      val good = live.coverage >= GOOD_COVERAGE
      Text("Now walk around inside the room. Coverage ${(live.coverage * 100).roundToInt()}%", fontSize = 13.sp)
      LinearProgressIndicator(progress = { live.coverage.toFloat() }, modifier = Modifier.fillMaxWidth())
      Walls(live) { editingWall = it }
      Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        val weight = Modifier.weight(1f)
        if (good) {
          Button(onClick = viewModel::nextRoom, enabled = live.canFinish, modifier = weight) { Text("Next room") }
          Button(onClick = viewModel::complete, enabled = live.canFinish, modifier = weight) { Text("Complete") }
        } else {
          OutlinedButton(onClick = viewModel::nextRoom, enabled = live.canFinish, modifier = weight) { Text("Next room") }
          OutlinedButton(onClick = viewModel::complete, enabled = live.canFinish, modifier = weight) { Text("Complete") }
        }
      }
      TextButton(onClick = viewModel::redoRoom) { Text("Redo room") }
    }
  }
  editingWall?.let { wall ->
    var value by remember(wall) { mutableStateOf("") }
    val measured = Geometry.wallLengths(live.polygon).getOrNull(wall) ?: return@let
    AlertDialog(
      onDismissRequest = { editingWall = null },
      title = { Text("Real length of wall ${wall + 1}") },
      text = {
        Column {
          Note("Measured ${Geometry.metres(measured)}. The whole survey and your step length are scaled to match.")
          OutlinedTextField(value, { value = it.take(8) }, label = { Text("Metres") }, singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal))
        }
      },
      confirmButton = {
        TextButton(
          enabled = value.replace(',', '.').toDoubleOrNull()?.let { it > 0 } == true,
          onClick = {
            value.replace(',', '.').toDoubleOrNull()?.let { viewModel.rescale(wall, it) }
            editingWall = null
          },
        ) { Text("Rescale") }
      },
      dismissButton = { TextButton(onClick = { editingWall = null }) { Text("Cancel") } },
    )
  }
}

@Composable
private fun Walls(live: LiveSurvey, onEdit: (Int) -> Unit) {
  Row(Modifier.horizontalScroll(rememberScrollState()), verticalAlignment = Alignment.CenterVertically) {
    Note("Tap a wall to correct:")
    Geometry.wallLengths(live.polygon).forEachIndexed { index, length ->
      TextButton(onClick = { onEdit(index) }) { Text("${index + 1}: ${Geometry.metres(length)}", fontSize = 12.sp) }
    }
  }
}

@Composable
private fun Buttons(primary: Pair<String, () -> Unit>, secondary: Pair<String, () -> Unit>?) {
  Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
    Button(onClick = primary.second, modifier = Modifier.weight(1f)) { Text(primary.first) }
    secondary?.let { OutlinedButton(onClick = it.second, modifier = Modifier.weight(1f)) { Text(it.first) } }
  }
}

@Composable
private fun Results(viewModel: RoomSurveyViewModel) {
  val survey = viewModel.result ?: return
  val weakest = Heatmap.weakest(survey.rooms)
  Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
    Text(survey.ssid, fontWeight = FontWeight.Bold)
    if (viewModel.heatCells.isEmpty()) LinearProgressIndicator(Modifier.fillMaxWidth())
    PlanView(
      Plan(rooms = survey.rooms, cells = viewModel.heatCells, weakest = weakest?.position, north = survey.northBearing),
      Modifier.height(380.dp),
    )
    Canvas(Modifier.fillMaxWidth().height(52.dp)) {
      drawIntoCanvas { PlanRenderer.legend(it.nativeCanvas, RectF(0f, 0f, size.width, size.height), density) }
    }
    survey.rooms.forEach { room ->
      val stats = Heatmap.stats(room.samples)
      val (width, depth) = Geometry.dimensions(room.polygon)
      Text("${room.name} · ${Geometry.metres(width)} × ${Geometry.metres(depth)}", fontSize = 13.sp,
        fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 6.dp))
      Note(if (stats == null) "No readings"
      else "Min ${stats.min} · average ${stats.average} · max ${stats.max} dBm · ${stats.count} readings")
    }
    weakest?.let { sample ->
      val room = survey.rooms.first { room -> room.samples.any { it === sample } }
      Text("Weakest measured spot: ${sample.rssi} dBm in ${room.name}", fontSize = 13.sp,
        modifier = Modifier.padding(top = 8.dp))
    }
    if (survey.anchor != null) {
      Row(verticalAlignment = Alignment.CenterVertically) {
        Checkbox(viewModel.includeLocation, { viewModel.includeLocation = it })
        Text("Include GPS location (±${survey.anchor.accuracyMetres.roundToInt()} m) in exports", fontSize = 13.sp)
      }
    }
    Buttons("Share PNG" to viewModel::sharePng, "Share CSV" to viewModel::shareCsv)
  }
}
