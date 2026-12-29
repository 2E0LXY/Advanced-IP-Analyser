package uk.co.twoe0lxy.ipanalyser.data.servers

import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream

data class ExecResult(
  val output: String,
  val errors: String = "",
  val exitCode: Int = 0,
  val truncated: Boolean = false,
  val timedOut: Boolean = false,
)

data class RemoteEntry(val name: String, val directory: Boolean, val link: Boolean, val size: Long, val modified: Long)

const val DEFAULT_OUTPUT_LIMIT = 256 * 1024

interface ShellChannel : Closeable {
  val input: InputStream
  fun write(data: ByteArray)
  fun resize(columns: Int, rows: Int)
}

interface SftpSession : Closeable {
  fun home(): String
  fun list(path: String): List<RemoteEntry>
  fun exists(path: String): Boolean
  fun mkdir(path: String)
  fun rename(from: String, to: String)
  fun delete(path: String, directory: Boolean)

  /** [progress] receives bytes so far and returns false to cancel. */
  fun download(path: String, target: OutputStream, progress: (Long) -> Boolean)
  fun upload(source: InputStream, path: String, progress: (Long) -> Boolean)
}

interface SshConnection : Closeable {
  val connected: Boolean

  suspend fun exec(
    command: String,
    stdin: String? = null,
    timeoutMillis: Long = 20_000,
    limit: Int = DEFAULT_OUTPUT_LIMIT,
  ): ExecResult

  suspend fun shell(columns: Int, rows: Int): ShellChannel
  suspend fun sftp(): SftpSession
}

fun interface SshConnector {
  suspend fun connect(profile: ServerProfile, secrets: Secrets): SshConnection
}

data class HostKeyInfo(val hostSpec: String, val type: String, val fingerprint: String, val blob: ByteArray)

class HostKeyUnknownException(val key: HostKeyInfo) :
  Exception("The host key has not been accepted yet. Open this server on its own to check the fingerprint.")

class HostKeyChangedException(val key: HostKeyInfo) : Exception(
  "WARNING: the host key for ${key.hostSpec} has CHANGED. The connection was refused and no password was sent. " +
    "Someone may be intercepting the connection, or the server was reinstalled.",
)
