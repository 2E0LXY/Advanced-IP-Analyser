package uk.co.twoe0lxy.ipanalyser.ui.main.servers

import android.app.Application
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import uk.co.twoe0lxy.ipanalyser.data.AdvancedNetworkTools
import uk.co.twoe0lxy.ipanalyser.data.servers.*
import java.io.File
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

sealed interface ServerScreen {
  data object Overview : ServerScreen
  data object Editor : ServerScreen
  data class Server(val id: String) : ServerScreen
  data object Snippets : ServerScreen
  data class SnippetEditor(val id: String?) : ServerScreen
  data class Targets(val snippetId: String) : ServerScreen
  data object Results : ServerScreen
}

enum class ServerSection(val label: String) { MONITOR("Monitor"), CONTAINERS("Containers"), TERMINAL("Terminal"), FILES("Files") }

/** Editor fields. Held only in memory: never written to saved instance state. */
class ProfileDraft(val original: ServerProfile?, val notice: String?) {
  var name by mutableStateOf(original?.name.orEmpty())
  var host by mutableStateOf(original?.host.orEmpty())
  var port by mutableStateOf((original?.port ?: 22).toString())
  var username by mutableStateOf(original?.username.orEmpty())
  var auth by mutableStateOf(original?.auth ?: AuthMethod.PASSWORD)
  var group by mutableStateOf(original?.group.orEmpty())
  var mac by mutableStateOf(original?.mac.orEmpty())
  var proxyType by mutableStateOf(original?.proxyType ?: ProxyType.NONE)
  var proxyHost by mutableStateOf(original?.proxyHost.orEmpty())
  var proxyPort by mutableStateOf(original?.proxyPort?.takeIf { it > 0 }?.toString().orEmpty())
  var proxyUser by mutableStateOf(original?.proxyUser.orEmpty())
  var password by mutableStateOf("")
  var privateKey by mutableStateOf("")
  var passphrase by mutableStateOf("")
  var proxyPassword by mutableStateOf("")
  var error by mutableStateOf<String?>(null)
  var saving by mutableStateOf(false)
}

data class Confirmation(val title: String, val text: String, val button: String, val action: () -> Unit)

data class HostKeyPrompt(val server: String, val key: HostKeyInfo, val accepted: () -> Unit)

data class MonitorState(
  val os: RemoteOs? = null,
  val metrics: Metrics? = null,
  val error: String? = null,
  val connecting: Boolean = false,
)

data class Sample(val cpu: Float?, val memory: Float?, val network: Float?)

data class OverviewState(val checking: Boolean = false, val online: Boolean? = null, val os: RemoteOs? = null, val metrics: Metrics? = null, val message: String = "")

data class ContainerState(val listing: ContainerListing? = null, val busy: Boolean = false, val error: String? = null)

data class Transfer(val label: String, val done: Long, val total: Long?)

data class FilesState(
  val path: String = "",
  val entries: List<RemoteEntry> = emptyList(),
  val busy: Boolean = false,
  val error: String? = null,
  val transfer: Transfer? = null,
)

data class RunState(
  val command: String = "",
  val targets: List<ServerProfile> = emptyList(),
  val results: Map<String, RunResult> = emptyMap(),
  val running: Boolean = false,
)

class TerminalState {
  val terminal = VtTerminal()
  var revision by mutableIntStateOf(0)
  var status by mutableStateOf("Connecting…")
  var open by mutableStateOf(false)
}

class ServersViewModel(application: Application) : AndroidViewModel(application) {
  private val directory = application.filesDir
  private val store = ServerStore(directory, SecretCipher(AndroidSecretKey::get))
  private val connector = JschConnector(File(directory, "ssh_known_hosts"))
  private val closer = CoroutineScope(Dispatchers.IO)

  var profiles by mutableStateOf(emptyList<ServerProfile>())
    private set
  var snippets by mutableStateOf(emptyList<Snippet>())
    private set
  private var stack by mutableStateOf(listOf<ServerScreen>(ServerScreen.Overview))
  val screen: ServerScreen get() = stack.last()
  var draft by mutableStateOf<ProfileDraft?>(null)
    private set
  var confirmation by mutableStateOf<Confirmation?>(null)
  var notice by mutableStateOf<String?>(null)
  var hostKeyPrompt by mutableStateOf<HostKeyPrompt?>(null)

  var section by mutableStateOf(ServerSection.MONITOR)
    private set
  var monitor by mutableStateOf(MonitorState())
    private set
  var monitorAttempt by mutableIntStateOf(0)
    private set
  private val histories = mutableStateMapOf<String, List<Sample>>()
  val overview = mutableStateMapOf<String, OverviewState>()
  private var overviewJob: Job? = null

  var containers by mutableStateOf(ContainerState())
    private set
  private var containerConnection: SshConnection? = null
  private var containerOs: RemoteOs? = null
  private var containerJob: Job? = null

  var terminal by mutableStateOf<TerminalState?>(null)
    private set
  private var shell: ShellChannel? = null
  private var shellConnection: SshConnection? = null
  private var terminalJob: Job? = null
  private val terminalWriter = Dispatchers.IO.limitedParallelism(1)

  var files by mutableStateOf(FilesState())
    private set
  private var sftp: SftpSession? = null
  private var sftpConnection: SshConnection? = null
  private var filesJob: Job? = null
  private val sftpLock = Mutex()
  private var cancelTransfer = AtomicBoolean(false)

  /** Remembered while the system document picker is open. */
  var pendingDownload: RemoteEntry? = null

  var run by mutableStateOf(RunState())
    private set
  private var runJob: Job? = null

  init {
    reload()
  }

  private fun reload() {
    try {
      profiles = store.profiles().sortedWith(compareBy<ServerProfile> { it.group.lowercase() }.thenBy { it.name.lowercase() })
      snippets = store.snippets().sortedWith(compareBy<Snippet> { it.group.lowercase() }.thenBy { it.name.lowercase() })
    } catch (_: Exception) {
      notice = "The saved servers could not be read."
    }
  }

  fun profile(id: String): ServerProfile? = profiles.firstOrNull { it.id == id }

  fun history(id: String): List<Sample> = histories[id].orEmpty()

  fun open(screen: ServerScreen) {
    stack = stack + screen
  }

  /** Returns false when already at the first screen. */
  fun back(): Boolean {
    if (stack.size <= 1) return false
    when (screen) {
      is ServerScreen.Server -> leaveServer()
      ServerScreen.Editor -> draft = null
      ServerScreen.Results -> stopRun()
      else -> Unit
    }
    stack = stack.dropLast(1)
    return true
  }

  fun openServer(id: String) {
    leaveServer()
    section = ServerSection.MONITOR
    monitor = MonitorState()
    open(ServerScreen.Server(id))
  }

  fun selectSection(value: ServerSection) {
    section = value
  }

  private suspend fun connect(profile: ServerProfile): SshConnection =
    withContext(Dispatchers.IO) { connector.connect(profile, store.secrets(profile.id)) }

  /** Turns a failure into the matching prompt and returns the line to show in place of the content. */
  private fun failed(error: Exception, profile: ServerProfile, retry: () -> Unit): String {
    when (error) {
      is HostKeyUnknownException -> hostKeyPrompt = HostKeyPrompt(profile.name, error.key) {
        viewModelScope.launch {
          try {
            withContext(Dispatchers.IO) { connector.trust(error.key) }
            retry()
          } catch (_: Exception) {
            notice = "The host key could not be saved."
          }
        }
      }
      is HostKeyChangedException ->
        notice = "${error.message}\n\nOffered ${error.key.type}\n${error.key.fingerprint}\n\n" +
          "Only if you know why the key changed, open the server's settings and choose Forget host key."
      is SecretsUnavailableException -> edit(profile, error.message)
    }
    return Failures.message(error)
  }

  // Profiles

  fun edit(profile: ServerProfile?, message: String? = null) {
    draft = ProfileDraft(profile, message)
    if (screen != ServerScreen.Editor) open(ServerScreen.Editor)
  }

  fun saveDraft() {
    val draft = draft ?: return
    if (draft.saving) return
    val profile = ServerProfile(
      id = draft.original?.id ?: UUID.randomUUID().toString(),
      name = draft.name.trim(),
      host = draft.host.trim().removePrefix("[").removeSuffix("]"),
      port = draft.port.trim().toIntOrNull() ?: 0,
      username = draft.username.trim(),
      auth = draft.auth,
      group = draft.group.trim(),
      mac = draft.mac.trim(),
      proxyType = draft.proxyType,
      proxyHost = draft.proxyHost.trim(),
      proxyPort = draft.proxyPort.trim().toIntOrNull() ?: 0,
      proxyUser = draft.proxyUser.trim(),
    )
    ProfileRules.problem(profile)?.let { draft.error = it; return }
    draft.saving = true
    viewModelScope.launch {
      try {
        val problem = withContext(Dispatchers.IO) {
          val old = draft.original?.let { runCatching { store.secrets(it.id) }.getOrNull() }
          val byKey = profile.auth == AuthMethod.KEY
          val newKey = draft.privateKey.isNotBlank()
          val secrets = Secrets(
            password = if (byKey) "" else draft.password.ifEmpty { old?.password.orEmpty() },
            privateKey = if (!byKey) "" else if (newKey) draft.privateKey.trim() + "\n" else old?.privateKey.orEmpty(),
            passphrase = if (!byKey) "" else if (newKey) draft.passphrase else draft.passphrase.ifEmpty { old?.passphrase.orEmpty() },
            proxyPassword = if (profile.proxyType == ProxyType.NONE || profile.proxyUser.isEmpty()) ""
            else draft.proxyPassword.ifEmpty { old?.proxyPassword.orEmpty() },
          )
          val missing = when {
            byKey && secrets.privateKey.isBlank() -> "Paste or import a private key."
            byKey -> JschConnector.keyProblem(secrets.privateKey, secrets.passphrase)
            secrets.password.isEmpty() -> "Enter the password."
            else -> null
          }
          if (missing == null) store.save(profile, secrets)
          missing
        }
        if (problem != null) draft.error = problem
        else {
          reload()
          overview.remove(profile.id)
          if (screen == ServerScreen.Editor) back()
          monitorAttempt++
        }
      } catch (_: Exception) {
        draft.error = "The server could not be saved: secure storage is unavailable."
      } finally {
        draft.saving = false
      }
    }
  }

  fun confirmDelete(profile: ServerProfile) {
    confirmation = Confirmation("Delete ${profile.name}?", "The profile and its saved credentials are removed from this device.", "Delete") {
      leaveServer()
      store.delete(profile.id)
      histories.remove(profile.id)
      overview.remove(profile.id)
      draft = null
      stack = listOf(ServerScreen.Overview)
      reload()
    }
  }

  fun confirmForgetHostKey(profile: ServerProfile) {
    confirmation = Confirmation(
      "Forget host key?",
      "The saved key for ${profile.host}:${profile.port} is removed. You will be asked to check the fingerprint on the next connection.",
      "Forget",
    ) {
      viewModelScope.launch {
        notice = try {
          withContext(Dispatchers.IO) { connector.forget(profile.host, profile.port) }
          "Host key forgotten."
        } catch (_: Exception) {
          "The host key could not be removed."
        }
      }
    }
  }

  fun wake(profile: ServerProfile) {
    viewModelScope.launch {
      notice = try {
        AdvancedNetworkTools(getApplication()).wakeOnLan(profile.mac, "")
      } catch (error: CancellationException) {
        throw error
      } catch (_: Exception) {
        "The Wake-on-LAN packet could not be sent."
      }
    }
  }

  // Overview

  fun refreshAll() {
    overviewJob?.cancel()
    overviewJob = viewModelScope.launch {
      val permits = Semaphore(4)
      profiles.forEach { profile ->
        overview[profile.id] = OverviewState(checking = true, message = "Checking…")
        launch {
          permits.withPermit {
            overview[profile.id] = try {
              connect(profile).useOffMain { connection ->
                val os = MonitorScripts.detect(connection)
                val first = MonitorScripts.sample(connection, os)
                val started = System.nanoTime()
                delay(1_000)
                val second = MonitorScripts.sample(connection, os)
                val metrics = Rates.compute(first, second, (System.nanoTime() - started) / 1e9)
                OverviewState(online = true, os = os, metrics = metrics, message = "Online")
              }
            } catch (error: CancellationException) {
              throw error
            } catch (error: Exception) {
              OverviewState(online = false, message = Failures.message(error))
            }
          }
        }
      }
    }
  }

  // Monitoring

  fun retryMonitor() {
    monitorAttempt++
  }

  /** Runs until cancelled, over one session. The caller cancels it when the screen is not visible. */
  suspend fun monitor(id: String) {
    val profile = profile(id) ?: return
    monitor = MonitorState(os = monitor.os, metrics = monitor.metrics, connecting = true)
    try {
      connect(profile).useOffMain { connection ->
        val os = MonitorScripts.detect(connection)
        var previous: RawSample? = null
        var previousTime = 0L
        while (true) {
          val time = System.nanoTime()
          val sample = MonitorScripts.sample(connection, os)
          val metrics = Rates.compute(previous, sample, (time - previousTime) / 1e9)
          monitor = MonitorState(os = os, metrics = metrics)
          if (previous != null) {
            val network = listOfNotNull(metrics.receiveRate, metrics.sendRate).takeIf { it.isNotEmpty() }?.sum()
            val point = Sample(metrics.cpuPercent?.toFloat(), metrics.memoryPercent?.toFloat(), network?.toFloat())
            histories[id] = (history(id) + point).takeLast(HISTORY)
          }
          val first = previous == null
          previous = sample
          previousTime = time
          delay(if (first) 1_000 else 3_000)
        }
      }
    } catch (error: CancellationException) {
      throw error
    } catch (error: Exception) {
      monitor = monitor.copy(error = failed(error, profile, ::retryMonitor), connecting = false)
    }
  }

  // Containers

  fun refreshContainers(id: String) = containerWork(id) { _, _ -> }

  fun confirmContainer(id: String, engine: ContainerEngine, container: Container, action: ContainerAction) {
    confirmation = Confirmation(
      "${action.label} ${container.name}?",
      "${ShellCommands.containerCommand(engine, action, container.id)}\n\non ${profile(id)?.name.orEmpty()}",
      action.label,
    ) {
      containerWork(id) { connection, os -> Containers.run(connection, os, engine, action, container.id) }
    }
  }

  private fun containerWork(id: String, work: suspend (SshConnection, RemoteOs) -> Unit) {
    val profile = profile(id) ?: return
    if (containers.busy) return
    containers = containers.copy(busy = true, error = null)
    containerJob = viewModelScope.launch {
      try {
        val connection = containerConnection?.takeIf { it.connected } ?: connect(profile).also { containerConnection = it }
        val os = containerOs ?: MonitorScripts.detect(connection).also { containerOs = it }
        var actionError: String? = null
        try {
          work(connection, os)
        } catch (error: SshFailure) {
          actionError = error.message
        }
        containers = ContainerState(Containers.list(connection, os), error = actionError)
      } catch (error: CancellationException) {
        throw error
      } catch (error: Exception) {
        containers = containers.copy(busy = false, error = failed(error, profile) { refreshContainers(id) })
      }
    }
  }

  // Terminal

  fun startTerminal(id: String) {
    val profile = profile(id) ?: return
    if (terminal?.open == true || terminalJob?.isActive == true) return
    closeTerminal()
    val state = TerminalState()
    terminal = state
    terminalJob = viewModelScope.launch {
      try {
        val connection = connect(profile)
        shellConnection = connection
        val columns = state.terminal.columns
        val rows = state.terminal.rows
        val channel = connection.shell(columns, rows)
        shell = channel
        state.open = true
        state.status = "Connected"
        // The screen may have been measured while the connection was being made.
        withContext(terminalWriter) { channel.resize(state.terminal.columns, state.terminal.rows) }
        withContext(Dispatchers.IO) {
          val buffer = ByteArray(8192)
          while (true) {
            val count = channel.input.read(buffer)
            if (count < 0) break
            state.terminal.feed(buffer, 0, count)
            state.terminal.takeReply().takeIf { it.isNotEmpty() }?.let { send(it) }
            state.revision++
          }
        }
        state.status = "Session ended"
      } catch (error: CancellationException) {
        throw error
      } catch (error: Exception) {
        state.status = failed(error, profile) { startTerminal(id) }
      } finally {
        state.open = false
      }
    }
  }

  fun send(text: String) {
    val channel = shell ?: return
    closer.launch(terminalWriter) { runCatching { channel.write(text.toByteArray(Charsets.UTF_8)) } }
  }

  fun resizeTerminal(columns: Int, rows: Int) {
    val state = terminal ?: return
    state.terminal.resize(columns, rows)
    state.revision++
    val channel = shell ?: return
    closer.launch(terminalWriter) { runCatching { channel.resize(state.terminal.columns, state.terminal.rows) } }
  }

  fun closeTerminal() {
    terminalJob?.cancel()
    close(shell, shellConnection)
    shell = null
    shellConnection = null
    terminal = null
  }

  // Files

  fun openFiles(id: String) {
    if (sftp == null && !files.busy) listFiles(id, files.path)
  }

  fun listFiles(id: String, path: String) = fileWork(id) { session -> show(session, path) }

  private suspend fun show(session: SftpSession, path: String) {
    val directory = path.ifEmpty { withContext(Dispatchers.IO) { session.home() } }
    val entries = withContext(Dispatchers.IO) { session.list(directory) }
    files = files.copy(path = directory, entries = entries)
  }

  private fun fileWork(id: String, work: suspend (SftpSession) -> Unit) {
    val profile = profile(id) ?: return
    if (files.busy) return
    files = files.copy(busy = true, error = null)
    filesJob = viewModelScope.launch {
      try {
        sftpLock.withLock {
          if (sftpConnection?.connected != true) {
            close(sftp, sftpConnection)
            sftp = null
            sftpConnection = connect(profile)
          }
          val session = sftp ?: sftpConnection!!.sftp().also { sftp = it }
          work(session)
        }
        files = files.copy(busy = false, transfer = null)
      } catch (error: CancellationException) {
        throw error
      } catch (error: Exception) {
        val cancelled = cancelTransfer.getAndSet(false)
        // A broken transfer can leave the channel unusable, so the next action opens a new one.
        close(sftp)
        sftp = null
        val message = if (cancelled) "Transfer cancelled." else failed(error, profile) { listFiles(id, files.path) }
        files = files.copy(busy = false, transfer = null, error = message)
      }
    }
  }

  fun makeDirectory(id: String, name: String) = fileWork(id) { session ->
    require(SftpPaths.validNewName(name)) { "That name is not allowed." }
    withContext(Dispatchers.IO) { session.mkdir(SftpPaths.join(files.path, name)) }
    show(session, files.path)
  }

  fun rename(id: String, entry: RemoteEntry, name: String) = fileWork(id) { session ->
    require(SftpPaths.validNewName(name)) { "That name is not allowed." }
    withContext(Dispatchers.IO) {
      val target = SftpPaths.join(files.path, name)
      require(!session.exists(target)) { "That name is already in use." }
      session.rename(SftpPaths.join(files.path, entry.name), target)
    }
    show(session, files.path)
  }

  fun confirmDeleteFile(id: String, entry: RemoteEntry) {
    val path = SftpPaths.join(files.path, entry.name)
    val directory = entry.directory && !entry.link
    confirmation = Confirmation(
      "Delete ${SftpPaths.display(entry.name)}?",
      "${SftpPaths.display(path)}\n\nThis permanently deletes it from the server." +
        if (directory) " Only an empty folder can be deleted." else "",
      "Delete",
    ) {
      fileWork(id) { session ->
        withContext(Dispatchers.IO) { session.delete(path, directory) }
        show(session, SftpPaths.parent(path))
      }
    }
  }

  fun download(id: String, target: Uri?) {
    val entry = pendingDownload ?: return
    pendingDownload = null
    if (target == null) return
    val resolver = getApplication<Application>().contentResolver
    val path = SftpPaths.join(files.path, entry.name)
    if (files.busy) return
    cancelTransfer = AtomicBoolean(false)
    fileWork(id) { session ->
      val cancel = cancelTransfer
      var complete = false
      try {
        files = files.copy(transfer = Transfer("Downloading ${SftpPaths.display(entry.name)}", 0, entry.size))
        withContext(Dispatchers.IO) {
          val output = resolver.openOutputStream(target, "wt") ?: throw SshFailure("The chosen file cannot be written.")
          output.use {
            session.download(path, it) { done ->
              files = files.copy(transfer = files.transfer?.copy(done = done))
              !cancel.get()
            }
          }
        }
        complete = true
      } finally {
        // Do not leave a partial file behind.
        if (!complete) withContext(NonCancellable + Dispatchers.IO) {
          runCatching { DocumentsContract.deleteDocument(resolver, target) }
        }
      }
    }
  }

  fun upload(id: String, source: Uri?) {
    if (source == null) return
    val resolver = getApplication<Application>().contentResolver
    var name = "upload"
    var size: Long? = null
    runCatching {
      resolver.query(source, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use {
        if (it.moveToFirst()) {
          name = it.getString(0) ?: name
          if (!it.isNull(1)) size = it.getLong(1)
        }
      }
    }
    if (!SftpPaths.validNewName(name)) {
      notice = "The chosen file's name cannot be used on the server."
      return
    }
    val path = SftpPaths.join(files.path, name)
    val directory = files.path
    fileWork(id) { session ->
      if (withContext(Dispatchers.IO) { session.exists(path) }) {
        confirmation = Confirmation(
          "Replace ${SftpPaths.display(name)}?",
          "${SftpPaths.display(path)} already exists. Cancelling part way leaves it incomplete.",
          "Replace",
        ) {
          fileWork(id) { send(it, resolver.openInputStream(source), path, directory, name, size) }
        }
      } else send(session, resolver.openInputStream(source), path, directory, name, size)
    }
  }

  private suspend fun send(
    session: SftpSession,
    input: java.io.InputStream?,
    path: String,
    directory: String,
    name: String,
    size: Long?,
  ) {
    cancelTransfer = AtomicBoolean(false)
    val cancel = cancelTransfer
    files = files.copy(transfer = Transfer("Uploading ${SftpPaths.display(name)}", 0, size))
    withContext(Dispatchers.IO) {
      (input ?: throw SshFailure("The chosen file cannot be read.")).use {
        session.upload(it, path) { done ->
          files = files.copy(transfer = files.transfer?.copy(done = done))
          !cancel.get()
        }
      }
    }
    show(session, directory)
  }

  fun cancelTransfer() {
    cancelTransfer.set(true)
  }

  // Snippets

  fun saveSnippet(id: String?, name: String, group: String, command: String): String? {
    if (name.isBlank()) return "Enter a name."
    if (command.isBlank()) return "Enter a command or script."
    return try {
      store.saveSnippet(Snippet(id ?: UUID.randomUUID().toString(), name.trim(), group.trim(), command.replace("\r\n", "\n")))
      reload()
      back()
      null
    } catch (_: Exception) {
      "The snippet could not be saved."
    }
  }

  fun confirmDeleteSnippet(snippet: Snippet) {
    confirmation = Confirmation("Delete ${snippet.name}?", "The snippet is removed from this device.", "Delete") {
      store.deleteSnippet(snippet.id)
      reload()
    }
  }

  fun confirmRun(snippet: Snippet, targets: List<ServerProfile>, timeoutSeconds: Int) {
    val list = targets.joinToString("\n") { "• ${it.name} (${it.username}@${it.host}:${it.port})" }
    confirmation = Confirmation(
      "Run on ${targets.size} server${if (targets.size == 1) "" else "s"}?",
      "Command:\n${snippet.command}\n\nServers:\n$list\n\nTimeout: $timeoutSeconds s",
      "Run",
    ) { startRun(snippet.command, targets, timeoutSeconds) }
  }

  private fun startRun(command: String, targets: List<ServerProfile>, timeoutSeconds: Int) {
    stopRun()
    run = RunState(command, targets, running = true)
    open(ServerScreen.Results)
    val runner = SnippetRunner(connector, store::secrets)
    runJob = viewModelScope.launch {
      runner.run(targets, command, timeoutSeconds * 1000L) { run = run.copy(results = run.results + (it.profile.id to it)) }
      run = run.copy(running = false)
    }
  }

  fun stopRun() {
    runJob?.cancel()
    run = run.copy(running = false)
  }

  // Lifetime

  private fun close(vararg resources: AutoCloseable?) {
    val open = resources.filterNotNull()
    if (open.isNotEmpty()) closer.launch { open.forEach { runCatching { it.close() } } }
  }

  private fun leaveServer() {
    closeTerminal()
    containerJob?.cancel()
    close(containerConnection)
    containerConnection = null
    containerOs = null
    containers = ContainerState()
    filesJob?.cancel()
    cancelTransfer.set(true)
    close(sftp, sftpConnection)
    sftp = null
    sftpConnection = null
    files = FilesState()
    pendingDownload = null
    monitor = MonitorState()
  }

  /** Called when the Servers window is closed: every session ends and typed secrets are discarded. */
  fun closeAll() {
    overviewJob?.cancel()
    overviewJob = null
    overview.entries.filter { it.value.checking }.map { it.key }.forEach { overview.remove(it) }
    stopRun()
    leaveServer()
    draft = null
    confirmation = null
    hostKeyPrompt = null
    notice = null
    stack = listOf(ServerScreen.Overview)
  }

  override fun onCleared() = closeAll()

  private companion object {
    const val HISTORY = 60
  }
}
