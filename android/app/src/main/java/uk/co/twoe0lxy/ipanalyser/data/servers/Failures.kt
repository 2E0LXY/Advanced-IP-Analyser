package uk.co.twoe0lxy.ipanalyser.data.servers

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/** Closing a session writes to the network, so it must not happen on the main thread. */
suspend fun <T> SshConnection.useOffMain(block: suspend (SshConnection) -> T): T = try {
  block(this)
} finally {
  withContext(NonCancellable + Dispatchers.IO) { runCatching { close() } }
}

object Failures {
  /** Only messages written by this feature are shown; library messages are replaced. */
  fun message(error: Throwable): String = when (error) {
    is SshFailure, is HostKeyUnknownException, is HostKeyChangedException, is SecretsUnavailableException ->
      error.message.orEmpty()
    is IllegalArgumentException -> error.message ?: "Invalid input."
    is com.jcraft.jsch.SftpException -> when (error.id) {
      com.jcraft.jsch.ChannelSftp.SSH_FX_PERMISSION_DENIED -> "Permission denied."
      com.jcraft.jsch.ChannelSftp.SSH_FX_NO_SUCH_FILE -> "No such file or directory."
      else -> "The server refused the file operation (a folder must be empty to be deleted, and names must be unused)."
    }
    else -> "The operation failed (${error.javaClass.simpleName})."
  }
}
