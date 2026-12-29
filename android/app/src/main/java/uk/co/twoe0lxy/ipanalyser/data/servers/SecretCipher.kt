package uk.co.twoe0lxy.ipanalyser.data.servers

import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class SecretsUnavailableException : Exception("The saved credentials can no longer be decrypted. Enter them again.")

/** AES-GCM sealing. The profile ID is authenticated, so a sealed blob cannot be moved to another profile. */
class SecretCipher(private val key: () -> SecretKey) {
  fun seal(secrets: Secrets, profileId: String): ByteArray {
    val plain = RecordCodec.encode(listOf(mapOf(
      "password" to secrets.password,
      "key" to secrets.privateKey,
      "passphrase" to secrets.passphrase,
      "proxy" to secrets.proxyPassword,
    ))).toByteArray(Charsets.UTF_8)
    val cipher = Cipher.getInstance(TRANSFORMATION)
    cipher.init(Cipher.ENCRYPT_MODE, key())
    cipher.updateAAD(profileId.toByteArray(Charsets.UTF_8))
    val sealed = cipher.doFinal(plain)
    plain.fill(0)
    return byteArrayOf(cipher.iv.size.toByte()) + cipher.iv + sealed
  }

  fun open(sealed: ByteArray, profileId: String): Secrets = try {
    val ivSize = sealed[0].toInt() and 0xff
    val cipher = Cipher.getInstance(TRANSFORMATION)
    cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, sealed.copyOfRange(1, 1 + ivSize)))
    cipher.updateAAD(profileId.toByteArray(Charsets.UTF_8))
    val plain = cipher.doFinal(sealed.copyOfRange(1 + ivSize, sealed.size))
    val record = RecordCodec.decode(String(plain, Charsets.UTF_8)).firstOrNull().orEmpty()
    plain.fill(0)
    Secrets(record["password"].orEmpty(), record["key"].orEmpty(), record["passphrase"].orEmpty(), record["proxy"].orEmpty())
  } catch (_: Exception) {
    // The cause is dropped on purpose: it must not carry key or ciphertext details into messages.
    throw SecretsUnavailableException()
  }

  private companion object {
    const val TRANSFORMATION = "AES/GCM/NoPadding"
  }
}
