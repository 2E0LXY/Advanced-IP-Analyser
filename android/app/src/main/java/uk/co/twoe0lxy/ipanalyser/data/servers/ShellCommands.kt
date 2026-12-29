package uk.co.twoe0lxy.ipanalyser.data.servers

enum class ContainerEngine(val command: String) { DOCKER("docker"), PODMAN("podman") }

enum class ContainerAction(val verb: String, val label: String) {
  START("start", "Start"),
  STOP("stop", "Stop"),
  RESTART("restart", "Restart"),
  PAUSE("pause", "Pause"),
  UNPAUSE("unpause", "Unpause"),
}

data class Container(val id: String, val name: String, val image: String, val status: String) {
  val paused: Boolean get() = status.contains("paused", true)
  val running: Boolean get() = !paused && status.startsWith("up", true)
  val actions: List<ContainerAction>
    get() = when {
      paused -> listOf(ContainerAction.UNPAUSE, ContainerAction.STOP)
      running -> listOf(ContainerAction.STOP, ContainerAction.RESTART, ContainerAction.PAUSE)
      else -> listOf(ContainerAction.START)
    }
}

data class ContainerListing(val engine: ContainerEngine, val containers: List<Container>)

object ShellCommands {
  private val containerId = Regex("^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")

  fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"

  fun validContainerId(id: String): Boolean = id.length <= 128 && containerId.matches(id)

  fun containerCommand(engine: ContainerEngine, action: ContainerAction, id: String): String {
    require(validContainerId(id)) { "Invalid container ID." }
    return "${engine.command} ${action.verb} $id"
  }
}

object Containers {
  private const val PATH_SETUP = "PATH=\"\$PATH:/usr/local/bin:/opt/homebrew/bin:/usr/sbin\"\n"
  private const val FORMAT = "{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}"

  private val listScript = PATH_SETUP + """
    if command -v docker >/dev/null 2>&1; then echo "engine=docker"; docker ps -a --no-trunc --format '$FORMAT'
    elif command -v podman >/dev/null 2>&1; then echo "engine=podman"; podman ps -a --no-trunc --format '$FORMAT'
    else echo "engine=none"; fi
  """.trimIndent() + "\n"

  suspend fun list(connection: SshConnection, os: RemoteOs): ContainerListing {
    if (os != RemoteOs.WINDOWS) return parse(connection.exec("sh -s", listScript, 30_000))
    var result: ExecResult? = null
    for (engine in ContainerEngine.entries) {
      val attempt = connection.exec("${engine.command} ps -a --no-trunc --format \"$FORMAT\"", timeoutMillis = 30_000)
      if (attempt.exitCode == 0 || permissionDenied(attempt)) {
        return parse(attempt.copy(output = "engine=${engine.command}\n" + attempt.output))
      }
      result = attempt
    }
    throw SshFailure("Docker or Podman was not found, or did not respond. ${result?.errors?.take(200).orEmpty()}".trim())
  }

  suspend fun run(connection: SshConnection, os: RemoteOs, engine: ContainerEngine, action: ContainerAction, id: String) {
    val command = ShellCommands.containerCommand(engine, action, id)
    val result = if (os == RemoteOs.WINDOWS) connection.exec(command, timeoutMillis = 60_000)
    else connection.exec("sh -s", "$PATH_SETUP$command\n", 60_000)
    check(result)
  }

  fun parse(result: ExecResult): ContainerListing {
    val lines = result.output.lines()
    val engineName = lines.firstOrNull { it.startsWith("engine=") }?.substringAfter('=')?.trim()
    if (engineName == "none") throw SshFailure("Docker or Podman is not installed or not on the PATH.")
    check(result)
    val engine = ContainerEngine.entries.firstOrNull { it.command == engineName }
      ?: throw SshFailure("The server did not return a container list.")
    val containers = lines.mapNotNull { line ->
      val parts = line.trim().split('|', limit = 4)
      if (parts.size != 4 || !ShellCommands.validContainerId(parts[0])) null
      else Container(parts[0], parts[1], parts[2], parts[3])
    }
    return ContainerListing(engine, containers)
  }

  private fun permissionDenied(result: ExecResult) = result.errors.contains("permission denied", true)

  private fun check(result: ExecResult) {
    if (permissionDenied(result)) {
      throw SshFailure(
        "Permission denied. The SSH user cannot access the container engine (for example, it is not in the docker group).",
      )
    }
    if (result.timedOut) throw SshFailure("The container command timed out.")
    if (result.exitCode != 0) {
      throw SshFailure(result.errors.trim().take(300).ifBlank { "The container command failed (exit ${result.exitCode})." })
    }
  }
}
