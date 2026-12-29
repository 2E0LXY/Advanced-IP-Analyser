package uk.co.twoe0lxy.ipanalyser.data.servers

enum class AuthMethod { PASSWORD, KEY }

enum class ProxyType { NONE, HTTP, SOCKS5 }

data class ServerProfile(
  val id: String,
  val name: String,
  val host: String,
  val port: Int = 22,
  val username: String,
  val auth: AuthMethod = AuthMethod.PASSWORD,
  val group: String = "",
  val mac: String = "",
  val proxyType: ProxyType = ProxyType.NONE,
  val proxyHost: String = "",
  val proxyPort: Int = 0,
  val proxyUser: String = "",
)

/** Credentials held only in memory. Deliberately not a data class, so nothing can print them. */
class Secrets(
  val password: String = "",
  val privateKey: String = "",
  val passphrase: String = "",
  val proxyPassword: String = "",
) {
  override fun toString() = "Secrets(redacted)"

  /** Removes any stored secret that happens to appear in a message from a library. */
  fun redact(message: String): String = listOf(password, passphrase, proxyPassword, privateKey)
    .filter { it.length >= 3 }
    .fold(message) { text, secret -> text.replace(secret, "[redacted]") }
}

data class Snippet(val id: String, val name: String, val group: String, val command: String)

object ProfileRules {
  private val macPattern = Regex("^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")

  private fun validHost(value: String) =
    value.isNotBlank() && value.length <= 253 && !value.startsWith("-") &&
      value.none { it.isWhitespace() || it.isISOControl() || it == '/' || it == '@' }

  /** Returns a message for the first problem, or null when the profile can be saved. */
  fun problem(profile: ServerProfile): String? = when {
    profile.name.isBlank() -> "Enter a name."
    !validHost(profile.host) -> "Enter a host name or IP address without spaces."
    profile.port !in 1..65535 -> "The port must be from 1 to 65535."
    profile.username.isBlank() || profile.username.any { it.isISOControl() } -> "Enter the username."
    profile.mac.isNotBlank() && !macPattern.matches(profile.mac) -> "Enter a MAC address such as AA:BB:CC:DD:EE:FF, or leave it empty."
    profile.proxyType != ProxyType.NONE && !validHost(profile.proxyHost) -> "Enter the proxy host."
    profile.proxyType != ProxyType.NONE && profile.proxyPort !in 1..65535 -> "The proxy port must be from 1 to 65535."
    else -> null
  }
}
