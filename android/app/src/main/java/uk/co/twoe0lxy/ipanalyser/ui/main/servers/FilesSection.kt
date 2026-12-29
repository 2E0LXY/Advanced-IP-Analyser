package uk.co.twoe0lxy.ipanalyser.ui.main.servers

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import uk.co.twoe0lxy.ipanalyser.data.servers.RemoteEntry
import uk.co.twoe0lxy.ipanalyser.data.servers.SftpPaths

@Composable
internal fun FilesSection(model: ServersViewModel, id: String) {
  LaunchedEffect(id) { model.openFiles(id) }
  val state = model.files
  var naming by remember { mutableStateOf(false) }
  var renaming by remember { mutableStateOf<RemoteEntry?>(null) }
  val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) {
    model.download(id, it)
  }
  val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { model.upload(id, it) }

  Column(Modifier.fillMaxSize()) {
    Note(SftpPaths.display(state.path))
    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
      TextButton(
        onClick = { model.listFiles(id, SftpPaths.parent(state.path)) },
        enabled = !state.busy && state.path.isNotEmpty() && state.path != "/",
      ) { Text("Up") }
      TextButton(onClick = { model.listFiles(id, state.path) }, enabled = !state.busy) { Text("Refresh") }
      TextButton(onClick = { naming = true }, enabled = !state.busy && state.path.isNotEmpty()) { Text("New folder") }
      TextButton(onClick = { pick.launch(arrayOf("*/*")) }, enabled = !state.busy && state.path.isNotEmpty()) { Text("Upload") }
    }
    state.transfer?.let { transfer ->
      Note("${transfer.label}: ${bytesText(transfer.done)}" + (transfer.total?.let { " of ${bytesText(it)}" }.orEmpty()))
      val total = transfer.total
      if (total != null && total > 0) {
        LinearProgressIndicator(progress = { (transfer.done.toFloat() / total).coerceIn(0f, 1f) }, modifier = Modifier.fillMaxWidth())
      } else LinearProgressIndicator(Modifier.fillMaxWidth())
      OutlinedButton(onClick = model::cancelTransfer) { Text("Cancel transfer") }
    } ?: run { if (state.busy) LinearProgressIndicator(Modifier.fillMaxWidth()) }
    state.error?.let { ErrorText(it) }
    LazyColumn(Modifier.weight(1f).fillMaxWidth()) {
      items(state.entries, key = { it.name }) { entry ->
        Panel(
          onClick = if (entry.directory && !state.busy) {
            { model.listFiles(id, SftpPaths.join(state.path, entry.name)) }
          } else null,
        ) {
          Heading(SftpPaths.display(entry.name) + if (entry.directory) "/" else "")
          Note(if (entry.directory) "Folder" else if (entry.link) "Link · ${bytesText(entry.size)}" else bytesText(entry.size))
          Row {
            if (!entry.directory) TextButton(
              onClick = {
                model.pendingDownload = entry
                save.launch(SftpPaths.downloadName(entry.name))
              },
              enabled = !state.busy,
            ) { Text("Download") }
            TextButton(onClick = { renaming = entry }, enabled = !state.busy) { Text("Rename") }
            TextButton(onClick = { model.confirmDeleteFile(id, entry) }, enabled = !state.busy) { Text("Delete") }
          }
        }
      }
    }
  }

  if (naming) NameDialog("New folder", "", { naming = false }) { model.makeDirectory(id, it) }
  renaming?.let { entry -> NameDialog("Rename", entry.name, { renaming = null }) { model.rename(id, entry, it) } }
}

@Composable
private fun NameDialog(title: String, initial: String, dismiss: () -> Unit, accept: (String) -> Unit) {
  var name by remember { mutableStateOf(initial) }
  AlertDialog(
    onDismissRequest = dismiss,
    title = { Text(title) },
    text = { OutlinedTextField(name, { name = it }, singleLine = true, label = { Text("Name") }) },
    confirmButton = {
      TextButton(
        onClick = {
          dismiss()
          accept(name)
        },
        enabled = SftpPaths.validNewName(name) && name != initial,
      ) { Text("OK") }
    },
    dismissButton = { TextButton(onClick = dismiss) { Text("Cancel") } },
  )
}
