package uk.co.twoe0lxy.ipanalyser.ui.main.servers

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle

@Composable
internal fun ServerDetail(model: ServersViewModel, id: String) {
  val profile = model.profile(id) ?: return
  Column(Modifier.fillMaxSize()) {
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
      ServerSection.entries.forEach { section ->
        FilterChip(selected = model.section == section, onClick = { model.selectSection(section) }, label = { Text(section.label) })
      }
      TextButton(onClick = { model.edit(profile) }) { Text("Settings") }
      if (profile.mac.isNotBlank()) TextButton(onClick = { model.wake(profile) }) { Text("Wake") }
    }
    Column(Modifier.weight(1f).fillMaxWidth()) {
      when (model.section) {
        ServerSection.MONITOR -> MonitorSection(model, id)
        ServerSection.CONTAINERS -> ContainersSection(model, id)
        ServerSection.TERMINAL -> TerminalSection(model, id)
        ServerSection.FILES -> FilesSection(model, id)
      }
    }
  }
}

@Composable
private fun MonitorSection(model: ServersViewModel, id: String) {
  val owner = LocalLifecycleOwner.current
  // Polling stops, and the session closes, while the app is not on screen.
  LaunchedEffect(id, model.monitorAttempt, owner) {
    owner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) { model.monitor(id) }
  }
  val state = model.monitor
  val metrics = state.metrics
  val history = model.history(id)
  Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
    if (state.connecting) LinearProgressIndicator(Modifier.fillMaxWidth())
    state.error?.let {
      Panel {
        ErrorText(it)
        if (metrics != null) Note("The figures below are the last ones received.")
        OutlinedButton(onClick = model::retryMonitor) { Text("Reconnect") }
      }
    }
    if (metrics == null) {
      if (state.error == null) Note("Reading the server's state…")
      return@Column
    }
    Panel {
      Heading("CPU ${percentText(metrics.cpuPercent)}")
      Sparkline(history.map { it.cpu }, 100f)
      metrics.corePercents.forEachIndexed { index, core -> Value("Core $index", percentText(core)) }
      if (metrics.corePercents.isEmpty()) Value("Per core", NOT_AVAILABLE)
      Value("Load (1, 5, 15 min)", loadText(metrics.load))
      Value("Uptime", uptimeText(metrics.uptimeSeconds))
      Value("System", state.os?.label ?: NOT_AVAILABLE)
    }
    Panel {
      Heading("Memory ${percentText(metrics.memoryPercent)}")
      Sparkline(history.map { it.memory }, 100f)
      Value("Memory", usageText(metrics.memoryUsed, metrics.memoryTotal))
      Value("Swap", usageText(metrics.swapUsed, metrics.swapTotal))
    }
    Panel {
      Heading("Disks")
      Value("All disks read", rateText(metrics.diskReadRate))
      Value("All disks written", rateText(metrics.diskWriteRate))
      if (metrics.disks.isEmpty()) Note(NOT_AVAILABLE)
      metrics.disks.forEach { disk ->
        Heading(disk.mount)
        Value("Used", usageText(disk.usedBytes, disk.totalBytes))
        Value("Read / write", "${rateText(disk.readRate)} / ${rateText(disk.writeRate)}")
      }
    }
    Panel {
      Heading("Network")
      Sparkline(history.map { it.network }, null)
      Value("TCP connections established", metrics.tcpConnections?.toString() ?: NOT_AVAILABLE)
      if (metrics.interfaces.isEmpty()) Note(NOT_AVAILABLE)
      metrics.interfaces.forEach {
        Heading(it.name)
        Value("Receiving / sending", "${rateText(it.receiveRate)} / ${rateText(it.sendRate)}")
        Value("Total received / sent", "${bytesText(it.received)} / ${bytesText(it.sent)}")
      }
    }
    Panel {
      Heading("Top processes")
      if (metrics.processes.isEmpty()) Note(NOT_AVAILABLE)
      metrics.processes.forEach {
        Value("${it.name} (${it.pid})", "CPU ${percentText(it.cpuPercent)} · ${bytesText(it.memoryBytes)}")
      }
    }
  }
}

/** Gaps are left where a reading was not available. */
@Composable
private fun Sparkline(values: List<Float?>, fixedMaximum: Float?) {
  val colour = MaterialTheme.colorScheme.primary
  val maximum = fixedMaximum ?: values.filterNotNull().maxOrNull()?.coerceAtLeast(1f) ?: 1f
  Canvas(Modifier.fillMaxWidth().height(40.dp).padding(vertical = 4.dp)) {
    val step = size.width / 59f
    fun point(index: Int, value: Float) =
      Offset(index * step, size.height * (1f - (value / maximum).coerceIn(0f, 1f)))
    values.forEachIndexed { index, value ->
      if (value == null) return@forEachIndexed
      val previous = values.getOrNull(index - 1)
      if (previous != null) drawLine(colour, point(index - 1, previous), point(index, value), 3f)
      else drawCircle(colour, 2f, point(index, value))
    }
  }
}

@Composable
private fun ContainersSection(model: ServersViewModel, id: String) {
  LaunchedEffect(id) { if (model.containers.listing == null) model.refreshContainers(id) }
  val state = model.containers
  Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
    if (state.busy) LinearProgressIndicator(Modifier.fillMaxWidth())
    OutlinedButton(onClick = { model.refreshContainers(id) }, enabled = !state.busy, modifier = Modifier.fillMaxWidth()) {
      Text("Refresh")
    }
    state.error?.let { ErrorText(it) }
    val listing = state.listing ?: return@Column
    Note("${listing.containers.size} container(s) · ${listing.engine.command}")
    listing.containers.forEach { container ->
      Panel {
        Heading(container.name)
        Note(container.image)
        Note(container.status)
        Row(Modifier.horizontalScroll(rememberScrollState())) {
          container.actions.forEach { action ->
            TextButton(
              onClick = { model.confirmContainer(id, listing.engine, container, action) },
              enabled = !state.busy,
            ) { Text(action.label) }
          }
        }
      }
    }
  }
}
