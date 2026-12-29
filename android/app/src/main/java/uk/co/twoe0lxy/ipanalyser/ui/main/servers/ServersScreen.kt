package uk.co.twoe0lxy.ipanalyser.ui.main.servers

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.viewmodel.compose.viewModel
import uk.co.twoe0lxy.ipanalyser.data.servers.AuthMethod
import uk.co.twoe0lxy.ipanalyser.data.servers.ProxyType

/** The entry point shown on the Tools page. */
@Composable
fun ServersEntry(open: Boolean, onOpenChange: (Boolean) -> Unit) {
  Panel(onClick = { onOpenChange(true) }) {
    Row(verticalAlignment = Alignment.CenterVertically) {
      Icon(Icons.Outlined.Dns, null, tint = MaterialTheme.colorScheme.primary)
      Column(Modifier.padding(start = 10.dp)) {
        Text("Servers", fontWeight = FontWeight.Bold)
        Note("Monitor and manage your own servers over SSH: status, containers, snippets, terminal and files.")
      }
    }
  }
  if (open) ServersWindow { onOpenChange(false) }
}

@Composable
private fun ServersWindow(onClose: () -> Unit) {
  val model: ServersViewModel = viewModel()
  fun leave() {
    model.closeAll()
    onClose()
  }
  Dialog(
    onDismissRequest = { if (!model.back()) leave() },
    properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false, dismissOnClickOutside = false),
  ) {
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
      Column(Modifier.fillMaxSize().safeDrawingPadding()) {
        val screen = model.screen
        val title = when (screen) {
          ServerScreen.Overview -> "Servers"
          ServerScreen.Editor -> if (model.draft?.original == null) "Add server" else "Edit server"
          is ServerScreen.Server -> model.profile(screen.id)?.name ?: "Server"
          ServerScreen.Snippets -> "Snippets"
          is ServerScreen.SnippetEditor -> if (screen.id == null) "New snippet" else "Edit snippet"
          is ServerScreen.Targets -> "Choose servers"
          ServerScreen.Results -> "Results"
        }
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
          IconButton(onClick = { if (!model.back()) leave() }) { Icon(Icons.AutoMirrored.Outlined.ArrowBack, "Back") }
          Text(title, fontWeight = FontWeight.Bold, fontSize = 18.sp, maxLines = 1, modifier = Modifier.weight(1f))
        }
        Box(Modifier.weight(1f).fillMaxWidth().padding(horizontal = 12.dp)) {
          when (screen) {
            ServerScreen.Overview -> OverviewScreen(model)
            ServerScreen.Editor -> model.draft?.let { EditorScreen(model, it) }
            is ServerScreen.Server -> ServerDetail(model, screen.id)
            ServerScreen.Snippets -> SnippetsScreen(model)
            is ServerScreen.SnippetEditor -> SnippetEditorScreen(model, screen.id)
            is ServerScreen.Targets -> TargetsScreen(model, screen.snippetId)
            ServerScreen.Results -> ResultsScreen(model)
          }
        }
      }
    }
    Prompts(model)
  }
}

@Composable
private fun Prompts(model: ServersViewModel) {
  model.confirmation?.let { confirmation ->
    AlertDialog(
      onDismissRequest = { model.confirmation = null },
      title = { Text(confirmation.title) },
      text = { Text(confirmation.text, Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState())) },
      confirmButton = {
        TextButton(onClick = {
          model.confirmation = null
          confirmation.action()
        }) { Text(confirmation.button) }
      },
      dismissButton = { TextButton(onClick = { model.confirmation = null }) { Text("Cancel") } },
    )
  }
  model.hostKeyPrompt?.let { prompt ->
    AlertDialog(
      onDismissRequest = { model.hostKeyPrompt = null },
      title = { Text("Trust this server?") },
      text = {
        Column {
          Text("${prompt.server} (${prompt.key.hostSpec}) has not been seen before. No password or key has been used yet.")
          Text("\nKey type: ${prompt.key.type}")
          Text(prompt.key.fingerprint, fontFamily = FontFamily.Monospace)
          Text("\nAccept only if this matches the fingerprint shown by the server itself.")
        }
      },
      confirmButton = {
        TextButton(onClick = {
          model.hostKeyPrompt = null
          prompt.accepted()
        }) { Text("Accept and connect") }
      },
      dismissButton = { TextButton(onClick = { model.hostKeyPrompt = null }) { Text("Cancel") } },
    )
  }
  model.notice?.let { notice ->
    AlertDialog(
      onDismissRequest = { model.notice = null },
      text = { Text(notice) },
      confirmButton = { TextButton(onClick = { model.notice = null }) { Text("Close") } },
    )
  }
}

@Composable
private fun OverviewScreen(model: ServersViewModel) {
  Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
      Button(onClick = { model.edit(null) }, modifier = Modifier.weight(1f)) { Text("Add") }
      OutlinedButton(
        onClick = model::refreshAll,
        enabled = model.profiles.isNotEmpty() && model.overview.values.none { it.checking },
        modifier = Modifier.weight(1f),
      ) { Text("Check all") }
      OutlinedButton(onClick = { model.open(ServerScreen.Snippets) }, modifier = Modifier.weight(1f)) { Text("Snippets") }
    }
    if (model.profiles.isEmpty()) Panel { Text("No servers yet. Add one with its SSH address and sign-in details.") }
    model.profiles.groupBy { it.group }.forEach { (group, profiles) ->
      if (group.isNotBlank()) Heading(group)
      profiles.forEach { profile ->
        val state = model.overview[profile.id]
        Panel(onClick = { model.openServer(profile.id) }) {
          Heading(profile.name)
          Note("${profile.username}@${profile.host}:${profile.port}")
          if (state == null) Note("Not checked")
          else if (state.online == true) {
            val metrics = state.metrics
            Note("Online · ${state.os?.label.orEmpty()}")
            Value("CPU", percentText(metrics?.cpuPercent))
            Value("Memory", percentText(metrics?.memoryPercent))
            Value("Load", loadText(metrics?.load))
            Value("Uptime", uptimeText(metrics?.uptimeSeconds))
          } else if (state.checking) Note(state.message) else ErrorText(state.message)
        }
      }
    }
  }
}

@Composable
internal fun Field(
  value: String,
  onChange: (String) -> Unit,
  label: String,
  secret: Boolean = false,
  lines: Int = 1,
  keyboard: KeyboardType = KeyboardType.Text,
) {
  OutlinedTextField(
    value,
    onChange,
    label = { Text(label) },
    singleLine = lines == 1,
    minLines = lines,
    maxLines = if (lines == 1) 1 else 8,
    visualTransformation = if (secret) PasswordVisualTransformation() else androidx.compose.ui.text.input.VisualTransformation.None,
    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = if (secret) KeyboardType.Password else keyboard),
    modifier = Modifier.fillMaxWidth(),
  )
}

@Composable
private fun Chips(options: List<String>, selected: Int, onSelect: (Int) -> Unit) {
  Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
    options.forEachIndexed { index, option ->
      FilterChip(selected = index == selected, onClick = { onSelect(index) }, label = { Text(option) })
    }
  }
}

@Composable
private fun EditorScreen(model: ServersViewModel, draft: ProfileDraft) {
  val context = LocalContext.current
  val importKey = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
    if (uri == null) return@rememberLauncherForActivityResult
    val text = runCatching {
      context.contentResolver.openInputStream(uri)?.use { input ->
        val buffer = ByteArray(64 * 1024 + 1)
        var size = 0
        while (size < buffer.size) {
          val count = input.read(buffer, size, buffer.size - size)
          if (count < 0) break
          size += count
        }
        if (size > 64 * 1024) null else String(buffer, 0, size, Charsets.UTF_8)
      }
    }.getOrNull()
    if (text == null) model.draft?.error = "The key file could not be read, or is larger than 64 KB."
    else model.draft?.privateKey = text
  }
  val keep = if (draft.original == null) "" else " (blank keeps the saved one)"
  Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
    draft.notice?.let { ErrorText(it) }
    Field(draft.name, { draft.name = it }, "Name")
    Field(draft.host, { draft.host = it }, "Host name or IP address", keyboard = KeyboardType.Uri)
    Field(draft.port, { draft.port = it }, "SSH port", keyboard = KeyboardType.Number)
    Field(draft.username, { draft.username = it }, "Username", keyboard = KeyboardType.Ascii)
    Chips(listOf("Password", "Private key"), draft.auth.ordinal) { draft.auth = AuthMethod.entries[it] }
    if (draft.auth == AuthMethod.PASSWORD) {
      Field(draft.password, { draft.password = it }, "Password$keep", secret = true)
    } else {
      // A stored key is never shown again. The field only takes a replacement.
      OutlinedTextField(
        draft.privateKey,
        { draft.privateKey = it },
        label = { Text("PEM or OpenSSH private key$keep") },
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
        maxLines = 4,
        modifier = Modifier.fillMaxWidth(),
      )
      OutlinedButton(onClick = { importKey.launch(arrayOf("*/*")) }, modifier = Modifier.fillMaxWidth()) { Text("Import key file") }
      Field(draft.passphrase, { draft.passphrase = it }, "Key passphrase (if any)", secret = true)
    }
    Field(draft.group, { draft.group = it }, "Group (optional)")
    Field(draft.mac, { draft.mac = it }, "MAC address for Wake-on-LAN (optional)", keyboard = KeyboardType.Ascii)
    Heading("Proxy")
    Chips(listOf("None", "HTTP CONNECT", "SOCKS5"), draft.proxyType.ordinal) { draft.proxyType = ProxyType.entries[it] }
    if (draft.proxyType != ProxyType.NONE) {
      Field(draft.proxyHost, { draft.proxyHost = it }, "Proxy host", keyboard = KeyboardType.Uri)
      Field(draft.proxyPort, { draft.proxyPort = it }, "Proxy port", keyboard = KeyboardType.Number)
      Field(draft.proxyUser, { draft.proxyUser = it }, "Proxy username (optional)", keyboard = KeyboardType.Ascii)
      Field(draft.proxyPassword, { draft.proxyPassword = it }, "Proxy password$keep", secret = true)
    }
    draft.error?.let { ErrorText(it) }
    Button(onClick = model::saveDraft, enabled = !draft.saving, modifier = Modifier.fillMaxWidth()) { Text("Save") }
    draft.original?.let { original ->
      OutlinedButton(onClick = { model.confirmForgetHostKey(original) }, modifier = Modifier.fillMaxWidth()) { Text("Forget host key") }
      OutlinedButton(onClick = { model.confirmDelete(original) }, modifier = Modifier.fillMaxWidth()) { Text("Delete server") }
    }
    Note("Credentials are encrypted with a key held in the Android Keystore on this device.")
  }
}

@Composable
private fun SnippetsScreen(model: ServersViewModel) {
  Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
    Button(onClick = { model.open(ServerScreen.SnippetEditor(null)) }, modifier = Modifier.fillMaxWidth()) { Text("New snippet") }
    if (model.snippets.isEmpty()) Panel { Text("Save commands or scripts here to run on one or more servers.") }
    model.snippets.groupBy { it.group }.forEach { (group, snippets) ->
      if (group.isNotBlank()) Heading(group)
      snippets.forEach { snippet ->
        Panel {
          Heading(snippet.name)
          Text(snippet.command, fontFamily = FontFamily.Monospace, fontSize = 12.sp, maxLines = 4)
          Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            TextButton(onClick = { model.open(ServerScreen.Targets(snippet.id)) }) { Text("Run") }
            TextButton(onClick = { model.open(ServerScreen.SnippetEditor(snippet.id)) }) { Text("Edit") }
            TextButton(onClick = { model.confirmDeleteSnippet(snippet) }) { Text("Delete") }
          }
        }
      }
    }
  }
}

@Composable
private fun SnippetEditorScreen(model: ServersViewModel, id: String?) {
  val original = model.snippets.firstOrNull { it.id == id }
  var name by remember(id) { mutableStateOf(original?.name.orEmpty()) }
  var group by remember(id) { mutableStateOf(original?.group.orEmpty()) }
  var command by remember(id) { mutableStateOf(original?.command.orEmpty()) }
  var error by remember(id) { mutableStateOf<String?>(null) }
  Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
    Field(name, { name = it }, "Name")
    Field(group, { group = it }, "Group (optional)")
    Field(command, { command = it }, "Command or script", lines = 4, keyboard = KeyboardType.Ascii)
    Note("Do not put passwords in snippets: they are stored unencrypted in the app's private storage.")
    error?.let { ErrorText(it) }
    Button(onClick = { error = model.saveSnippet(id, name, group, command) }, modifier = Modifier.fillMaxWidth()) { Text("Save") }
  }
}

@Composable
private fun TargetsScreen(model: ServersViewModel, snippetId: String) {
  val snippet = model.snippets.firstOrNull { it.id == snippetId } ?: return
  var selected by remember { mutableStateOf(emptySet<String>()) }
  var timeout by remember { mutableStateOf("60") }
  val seconds = timeout.toIntOrNull()?.takeIf { it in 1..3600 }
  Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
    Heading(snippet.name)
    Text(snippet.command, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
    model.profiles.forEach { profile ->
      Row(verticalAlignment = Alignment.CenterVertically) {
        Checkbox(
          checked = profile.id in selected,
          onCheckedChange = { selected = if (it) selected + profile.id else selected - profile.id },
        )
        Column {
          Text(profile.name)
          Note("${profile.group.ifBlank { "No group" }} · ${profile.username}@${profile.host}")
        }
      }
    }
    if (model.profiles.isEmpty()) Note("Add a server first.")
    TextButton(onClick = { selected = model.profiles.map { it.id }.toSet() }) { Text("Select all") }
    Field(timeout, { timeout = it }, "Timeout in seconds (1 to 3600)", keyboard = KeyboardType.Number)
    Button(
      onClick = { model.confirmRun(snippet, model.profiles.filter { it.id in selected }, seconds!!) },
      enabled = selected.isNotEmpty() && seconds != null,
      modifier = Modifier.fillMaxWidth(),
    ) { Text("Review and run") }
  }
}
