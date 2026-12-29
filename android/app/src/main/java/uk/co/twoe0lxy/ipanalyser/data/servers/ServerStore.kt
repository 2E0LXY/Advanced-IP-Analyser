package uk.co.twoe0lxy.ipanalyser.data.servers

import java.io.File
import java.util.Base64

/** Profiles and snippets in app-private files. Credentials are only ever written sealed. */
class ServerStore(directory: File, private val cipher: SecretCipher) {
  private val profileFile = File(directory, "server_profiles")
  private val snippetFile = File(directory, "server_snippets")

  @Synchronized
  fun profiles(): List<ServerProfile> = read(profileFile).mapNotNull(::toProfile)

  /** Passing null [secrets] keeps the credentials already stored for this profile. */
  @Synchronized
  fun save(profile: ServerProfile, secrets: Secrets?) {
    val records = read(profileFile)
    val previous = records.firstOrNull { it["id"] == profile.id }
    val sealed = if (secrets != null) Base64.getEncoder().encodeToString(cipher.seal(secrets, profile.id))
    else previous?.get("sealed").orEmpty()
    val record = toRecord(profile) + ("sealed" to sealed)
    write(profileFile, if (previous == null) records + record else records.map { if (it["id"] == profile.id) record else it })
  }

  @Synchronized
  fun delete(id: String) = write(profileFile, read(profileFile).filterNot { it["id"] == id })

  /** @throws SecretsUnavailableException when nothing is stored or the Keystore key has been lost. */
  @Synchronized
  fun secrets(id: String): Secrets {
    val sealed = read(profileFile).firstOrNull { it["id"] == id }?.get("sealed")
    if (sealed.isNullOrBlank()) throw SecretsUnavailableException()
    val bytes = runCatching { Base64.getDecoder().decode(sealed) }.getOrElse { throw SecretsUnavailableException() }
    return cipher.open(bytes, id)
  }

  @Synchronized
  fun snippets(): List<Snippet> = read(snippetFile).mapNotNull {
    Snippet(it["id"] ?: return@mapNotNull null, it["name"].orEmpty(), it["group"].orEmpty(), it["command"].orEmpty())
  }

  @Synchronized
  fun saveSnippet(snippet: Snippet) {
    val all = snippets()
    writeSnippets(if (all.none { it.id == snippet.id }) all + snippet else all.map { if (it.id == snippet.id) snippet else it })
  }

  @Synchronized
  fun deleteSnippet(id: String) = writeSnippets(snippets().filterNot { it.id == id })

  private fun writeSnippets(snippets: List<Snippet>) = write(snippetFile, snippets.map {
    mapOf("id" to it.id, "name" to it.name, "group" to it.group, "command" to it.command)
  })

  private fun read(file: File): List<Map<String, String>> =
    if (file.exists()) RecordCodec.decode(file.readText()) else emptyList()

  private fun write(file: File, records: List<Map<String, String>>) {
    val temporary = File(file.path + ".tmp")
    temporary.writeText(RecordCodec.encode(records))
    if (!temporary.renameTo(file)) {
      file.delete()
      check(temporary.renameTo(file)) { "Could not save." }
    }
  }

  private fun toRecord(profile: ServerProfile) = mapOf(
    "id" to profile.id, "name" to profile.name, "host" to profile.host, "port" to profile.port.toString(),
    "user" to profile.username, "auth" to profile.auth.name, "group" to profile.group, "mac" to profile.mac,
    "proxyType" to profile.proxyType.name, "proxyHost" to profile.proxyHost,
    "proxyPort" to profile.proxyPort.toString(), "proxyUser" to profile.proxyUser,
  )

  private fun toProfile(record: Map<String, String>): ServerProfile? = ServerProfile(
    id = record["id"] ?: return null,
    name = record["name"].orEmpty(),
    host = record["host"].orEmpty(),
    port = record["port"]?.toIntOrNull() ?: 22,
    username = record["user"].orEmpty(),
    auth = AuthMethod.entries.firstOrNull { it.name == record["auth"] } ?: AuthMethod.PASSWORD,
    group = record["group"].orEmpty(),
    mac = record["mac"].orEmpty(),
    proxyType = ProxyType.entries.firstOrNull { it.name == record["proxyType"] } ?: ProxyType.NONE,
    proxyHost = record["proxyHost"].orEmpty(),
    proxyPort = record["proxyPort"]?.toIntOrNull() ?: 0,
    proxyUser = record["proxyUser"].orEmpty(),
  )
}
