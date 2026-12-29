package uk.co.twoe0lxy.ipanalyser.data.servers

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit

data class RunResult(val profile: ServerProfile, val result: ExecResult? = null, val failure: String? = null) {
  val summary: String
    get() = when {
      failure != null -> "Failed: $failure"
      result == null -> "Waiting"
      result.timedOut -> "Timed out"
      else -> "Exit code ${result.exitCode}"
    } + if (result?.truncated == true) " (output truncated)" else ""
}

class SnippetRunner(
  private val connector: SshConnector,
  private val secrets: (String) -> Secrets,
  private val parallelism: Int = 4,
) {
  suspend fun run(
    targets: List<ServerProfile>,
    command: String,
    timeoutMillis: Long,
    onResult: (RunResult) -> Unit = {},
  ): List<RunResult> = coroutineScope {
    val permits = Semaphore(parallelism)
    targets.map { profile ->
      async {
        permits.withPermit { runOne(profile, command, timeoutMillis).also(onResult) }
      }
    }.awaitAll()
  }

  private suspend fun runOne(profile: ServerProfile, command: String, timeoutMillis: Long): RunResult = try {
    connector.connect(profile, secrets(profile.id)).useOffMain {
      RunResult(profile, it.exec(command, timeoutMillis = timeoutMillis, limit = DEFAULT_OUTPUT_LIMIT))
    }
  } catch (error: CancellationException) {
    throw error
  } catch (error: Exception) {
    RunResult(profile, failure = Failures.message(error))
  }
}
