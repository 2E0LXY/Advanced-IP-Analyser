package uk.co.twoe0lxy.ipanalyser.data.servers

/** Remote names come from the server and are not trusted. */
object SftpPaths {
  /** Names that stay inside the listed directory. */
  fun safeListedName(name: String): Boolean =
    name.isNotEmpty() && name != "." && name != ".." && '/' !in name && '\u0000' !in name

  /** A name the user may give to a new or renamed item. */
  fun validNewName(name: String): Boolean =
    safeListedName(name) && name.length <= 255 && name.none { it.isISOControl() }

  fun join(directory: String, name: String): String {
    require(safeListedName(name)) { "That name is not allowed." }
    return if (directory.endsWith("/")) directory + name else "$directory/$name"
  }

  fun parent(path: String): String {
    val trimmed = path.trimEnd('/')
    val cut = trimmed.lastIndexOf('/')
    return if (cut <= 0) "/" else trimmed.substring(0, cut)
  }

  /** A suggestion for the system document picker: no separators, control or direction characters. */
  fun downloadName(name: String): String = name
    .map { if (it == '/' || it == '\\' || it.isISOControl() || it.category == CharCategory.FORMAT) '_' else it }
    .joinToString("")
    .trimStart('.')
    .take(120)
    .ifBlank { "download" }

  /** Text safe to show: control and bidirectional override characters are made visible. */
  fun display(name: String): String = name
    .map { if (it.isISOControl() || it.category == CharCategory.FORMAT) '\uFFFD' else it }
    .joinToString("")

  fun escape(path: String): String = buildString {
    path.forEach { if (it == '\\' || it == '*' || it == '?') append('\\'); append(it) }
  }
}
