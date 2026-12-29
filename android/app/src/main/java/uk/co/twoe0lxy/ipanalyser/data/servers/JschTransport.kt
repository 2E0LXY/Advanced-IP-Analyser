package uk.co.twoe0lxy.ipanalyser.data.servers

import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.ChannelSftp
import com.jcraft.jsch.ChannelShell
import com.jcraft.jsch.HostKey
import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.JSch
import com.jcraft.jsch.KeyPair
import com.jcraft.jsch.ProxyHTTP
import com.jcraft.jsch.ProxySOCKS5
import com.jcraft.jsch.Session
import com.jcraft.jsch.SftpException
import com.jcraft.jsch.SftpProgressMonitor
import com.jcraft.jsch.UIKeyboardInteractive
import com.jcraft.jsch.UserInfo
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.coroutineContext

/** Runs blocking network work on the IO dispatcher and calls [abort] if the coroutine is cancelled meanwhile. */
private suspend fun <T> abortable(abort: () -> Unit, block: suspend () -> T): T = coroutineScope {
  val finished = AtomicBoolean(false)
  val watcher = launch(Dispatchers.IO, start = CoroutineStart.ATOMIC) {
    try {
      awaitCancellation()
    } finally {
      if (!finished.get()) runCatching(abort)
    }
  }
  try {
    withContext(Dispatchers.IO) { block() }.also { finished.set(true) }
  } finally {
    // A failure or cancellation leaves the flag false, so the watcher releases the resource.
    watcher.cancel()
  }
}

/** Records the offered host key and treats a different key type for a known host as a change. */
private class CheckingRepository(private val delegate: HostKeyRepository) : HostKeyRepository by delegate {
  var offered: Pair<String, ByteArray>? = null
  var result = HostKeyRepository.OK

  override fun check(host: String, key: ByteArray): Int {
    offered = host to key
    result = delegate.check(host, key)
    if (result == HostKeyRepository.NOT_INCLUDED && delegate.getHostKey(host, null).orEmpty().isNotEmpty()) {
      result = HostKeyRepository.CHANGED
    }
    return result
  }
}

/** Never says yes to a prompt. Answers hidden keyboard-interactive prompts with the password. */
private class SilentUserInfo(private val password: String) : UserInfo, UIKeyboardInteractive {
  override fun getPassword() = password
  override fun getPassphrase(): String? = null
  override fun promptYesNo(message: String) = false
  override fun promptPassphrase(message: String) = false
  override fun promptPassword(message: String) = false
  override fun showMessage(message: String) = Unit
  override fun promptKeyboardInteractive(
    destination: String?,
    name: String?,
    instruction: String?,
    prompt: Array<out String>?,
    echo: BooleanArray?,
  ): Array<String>? =
    if (password.isEmpty() || echo?.any { it } == true) null else Array(prompt?.size ?: 0) { password }
}

class JschConnector(private val knownHosts: File, private val connectTimeoutMillis: Int = 10_000) : SshConnector {
  private fun jsch() = JSch().apply {
    synchronized(LOCK) {
      if (!knownHosts.exists()) knownHosts.createNewFile()
      setKnownHosts(knownHosts.path)
    }
  }

  /** Remembers a host key the user has checked and accepted. */
  fun trust(key: HostKeyInfo) = synchronized(LOCK) {
    jsch().hostKeyRepository.add(HostKey(key.hostSpec, key.blob), null)
  }

  fun forget(host: String, port: Int) = synchronized(LOCK) {
    jsch().hostKeyRepository.remove(hostSpec(host, port), null)
  }

  override suspend fun connect(profile: ServerProfile, secrets: Secrets): SshConnection {
    val jsch = jsch()
    val repository = CheckingRepository(jsch.hostKeyRepository)
    var session: Session? = null
    try {
      return abortable({ session?.disconnect() }) {
        if (profile.auth == AuthMethod.KEY) {
          jsch.addIdentity(
            "profile",
            secrets.privateKey.toByteArray(Charsets.UTF_8),
            null,
            secrets.passphrase.takeIf { it.isNotEmpty() }?.toByteArray(Charsets.UTF_8),
          )
        }
        val created = jsch.getSession(profile.username, profile.host, profile.port)
        session = created
        created.hostKeyRepository = repository
        created.setConfig("StrictHostKeyChecking", "yes")
        if (profile.auth == AuthMethod.KEY) {
          created.setConfig("PreferredAuthentications", "publickey")
        } else {
          created.setConfig("PreferredAuthentications", "password,keyboard-interactive")
          created.setPassword(secrets.password)
        }
        created.userInfo = SilentUserInfo(if (profile.auth == AuthMethod.PASSWORD) secrets.password else "")
        when (profile.proxyType) {
          ProxyType.HTTP -> created.setProxy(ProxyHTTP(profile.proxyHost, profile.proxyPort).apply {
            if (profile.proxyUser.isNotEmpty()) setUserPasswd(profile.proxyUser, secrets.proxyPassword)
          })
          ProxyType.SOCKS5 -> created.setProxy(ProxySOCKS5(profile.proxyHost, profile.proxyPort).apply {
            if (profile.proxyUser.isNotEmpty()) setUserPasswd(profile.proxyUser, secrets.proxyPassword)
          })
          ProxyType.NONE -> Unit
        }
        created.serverAliveInterval = 15_000
        created.serverAliveCountMax = 3
        created.connect(connectTimeoutMillis)
        JschConnection(created)
      }
    } catch (error: Exception) {
      session?.disconnect()
      if (error is kotlinx.coroutines.CancellationException) throw error
      coroutineContext.ensureActive()
      val offered = repository.offered
      if (offered != null && repository.result != HostKeyRepository.OK) {
        val info = describe(offered.first, offered.second)
        if (repository.result == HostKeyRepository.NOT_INCLUDED) throw HostKeyUnknownException(info)
        throw HostKeyChangedException(info)
      }
      throw SshFailure(explain(profile, secrets, error.message.orEmpty()))
    }
  }

  private fun explain(profile: ServerProfile, secrets: Secrets, message: String): String = when {
    message.contains("Auth fail", true) || message.contains("Auth cancel", true) ->
      if (profile.auth == AuthMethod.KEY) {
        "Authentication failed. Check the username, key and passphrase. Ed25519 keys may not work on this device; RSA or ECDSA keys do."
      } else "Authentication failed. Check the username and password."
    message.contains("timeout", true) || message.contains("timed out", true) -> "The connection timed out."
    else -> "Could not connect: ${secrets.redact(message).take(200)}"
  }

  companion object {
    private val LOCK = Any()

    fun hostSpec(host: String, port: Int) = if (port == 22) host else "[$host]:$port"

    fun describe(hostSpec: String, blob: ByteArray): HostKeyInfo {
      val length = if (blob.size >= 4) java.nio.ByteBuffer.wrap(blob).int else 0
      val type = if (length in 1..(blob.size - 4)) String(blob, 4, length, Charsets.US_ASCII) else "unknown"
      val digest = MessageDigest.getInstance("SHA-256").digest(blob)
      return HostKeyInfo(hostSpec, type, "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(digest), blob)
    }

    /** Returns a message when the private key cannot be used, otherwise null. */
    fun keyProblem(privateKey: String, passphrase: String): String? = try {
      val pair = KeyPair.load(JSch(), privateKey.toByteArray(Charsets.UTF_8), null)
      val usable = !pair.isEncrypted || pair.decrypt(passphrase)
      pair.dispose()
      if (usable) null else "The passphrase does not unlock this key."
    } catch (_: Exception) {
      "This is not a readable PEM or OpenSSH private key."
    }
  }
}

/** A failure whose message is safe to show: it never contains credentials. */
class SshFailure(message: String) : Exception(message)

private class JschConnection(private val session: Session) : SshConnection {
  override val connected: Boolean get() = session.isConnected

  override suspend fun exec(command: String, stdin: String?, timeoutMillis: Long, limit: Int): ExecResult {
    var channel: ChannelExec? = null
    return try {
      abortable({ channel?.disconnect() }) {
        val opened = session.openChannel("exec") as ChannelExec
        channel = opened
        opened.setCommand(command)
        val output = opened.inputStream
        val errors = opened.errStream
        val input = opened.outputStream
        opened.connect(8_000)
        if (stdin != null) input.write(stdin.toByteArray(Charsets.UTF_8))
        input.close()
        val out = BoundedBuffer(limit)
        val err = BoundedBuffer(limit)
        val chunk = ByteArray(8192)
        val deadline = System.nanoTime() + timeoutMillis * 1_000_000
        var timedOut = false
        fun drain(stream: InputStream, buffer: BoundedBuffer): Boolean {
          if (stream.available() <= 0) return false
          val count = stream.read(chunk, 0, minOf(chunk.size, stream.available()))
          if (count > 0) buffer.write(chunk, 0, count)
          return count > 0
        }
        while (true) {
          coroutineContext.ensureActive()
          val closed = opened.isClosed
          val moved = drain(output, out) or drain(errors, err)
          if (closed && !moved) break
          if (System.nanoTime() > deadline) {
            timedOut = true
            break
          }
          if (!moved) Thread.sleep(15)
        }
        val exit = if (timedOut) -1 else opened.exitStatus
        opened.disconnect()
        ExecResult(out.text(), err.text(), exit, out.truncated || err.truncated, timedOut)
      }
    } catch (error: kotlinx.coroutines.CancellationException) {
      throw error
    } catch (_: Exception) {
      channel?.disconnect()
      throw SshFailure("The SSH connection was lost.")
    }
  }

  override suspend fun shell(columns: Int, rows: Int): ShellChannel = withContext(Dispatchers.IO) {
    val channel = session.openChannel("shell") as ChannelShell
    channel.setPtyType("xterm-256color", columns, rows, 0, 0)
    val input = channel.inputStream
    val output = channel.outputStream
    channel.connect(8_000)
    object : ShellChannel {
      override val input: InputStream = input
      override fun write(data: ByteArray) {
        output.write(data)
        output.flush()
      }
      override fun resize(columns: Int, rows: Int) = channel.setPtySize(columns, rows, 0, 0)
      override fun close() = channel.disconnect()
    }
  }

  override suspend fun sftp(): SftpSession = withContext(Dispatchers.IO) {
    val channel = session.openChannel("sftp") as ChannelSftp
    channel.connect(8_000)
    JschSftp(channel)
  }

  override fun close() = session.disconnect()
}

private class JschSftp(private val channel: ChannelSftp) : SftpSession {
  /** JSch treats `*`, `?` and `\` in paths as wildcards; escape them so only the named file is touched. */
  private fun literal(path: String) = SftpPaths.escape(path)

  override fun home(): String = channel.home

  override fun list(path: String): List<RemoteEntry> {
    val entries = mutableListOf<RemoteEntry>()
    channel.ls(literal(path), ChannelSftp.LsEntrySelector { entry ->
      if (SftpPaths.safeListedName(entry.filename)) {
        val attributes = entry.attrs
        entries += RemoteEntry(
          entry.filename,
          attributes.isDir,
          attributes.isLink,
          attributes.size,
          attributes.mTime.toLong() and 0xffffffffL,
        )
      }
      if (entries.size >= MAX_ENTRIES) ChannelSftp.LsEntrySelector.BREAK else ChannelSftp.LsEntrySelector.CONTINUE
    })
    return entries.sortedWith(compareBy<RemoteEntry> { !it.directory }.thenBy { it.name.lowercase() })
  }

  override fun exists(path: String): Boolean = try {
    channel.lstat(literal(path))
    true
  } catch (error: SftpException) {
    if (error.id == ChannelSftp.SSH_FX_NO_SUCH_FILE) false else throw error
  }

  // JSch sends the mkdir path as given, so it must not be escaped.
  override fun mkdir(path: String) = channel.mkdir(path)

  override fun rename(from: String, to: String) = channel.rename(literal(from), literal(to))

  override fun delete(path: String, directory: Boolean) =
    if (directory) channel.rmdir(literal(path)) else channel.rm(literal(path))

  override fun download(path: String, target: OutputStream, progress: (Long) -> Boolean) {
    val monitor = Monitor(progress)
    channel.get(literal(path), target, monitor)
    if (monitor.cancelled) throw SshFailure("Transfer cancelled.")
  }

  override fun upload(source: InputStream, path: String, progress: (Long) -> Boolean) {
    val monitor = Monitor(progress)
    channel.put(source, literal(path), monitor, ChannelSftp.OVERWRITE)
    if (monitor.cancelled) throw SshFailure("Transfer cancelled.")
  }

  override fun close() = channel.disconnect()

  private class Monitor(private val progress: (Long) -> Boolean) : SftpProgressMonitor {
    var cancelled = false
    private var total = 0L
    override fun init(operation: Int, source: String?, destination: String?, size: Long) = Unit
    override fun count(count: Long): Boolean {
      total += count
      if (!progress(total)) cancelled = true
      return !cancelled
    }
    override fun end() = Unit
  }

  private companion object {
    const val MAX_ENTRIES = 5_000
  }
}
