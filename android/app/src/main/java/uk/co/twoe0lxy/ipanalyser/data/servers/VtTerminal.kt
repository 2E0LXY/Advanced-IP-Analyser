package uk.co.twoe0lxy.ipanalyser.data.servers

/**
 * A compact xterm-compatible screen model. Colours are -1 for the default, 0..255 for the palette,
 * or [RGB] or-ed with 0xRRGGBB. Not thread safe by itself: all public methods are synchronised.
 */
class VtTerminal(columns: Int = 80, rows: Int = 24, private val scrollbackLimit: Int = 2000) {
  data class Cell(val code: Int = 32, val fg: Int = DEFAULT, val bg: Int = DEFAULT, val flags: Int = 0)

  data class Screen(
    val lines: List<Array<Cell>>,
    val cursorColumn: Int,
    val cursorRow: Int,
    val cursorVisible: Boolean,
    val scrollbackSize: Int,
  )

  var columns = columns.coerceIn(2, MAX_SIZE)
    private set
  var rows = rows.coerceIn(2, MAX_SIZE)
    private set

  private var grid = MutableList(this.rows) { blankLine() }
  private var savedPrimary: MutableList<Array<Cell>>? = null
  private val scrollback = ArrayDeque<Array<Cell>>()
  private var x = 0
  private var y = 0
  private var wrapPending = false
  private var top = 0
  private var bottom = this.rows - 1
  private var fg = DEFAULT
  private var bg = DEFAULT
  private var flags = 0
  private var saved = Saved()
  private var alternateSaved = Saved()
  private var autoWrap = true
  private var insertMode = false
  private var cursorVisible = true
  private var lastCode = 32

  var applicationCursorKeys = false
    private set
  var bracketedPaste = false
    private set

  private val reply = StringBuilder()
  private var state = State.GROUND
  private val parameters = StringBuilder()
  private var utfRemaining = 0
  private var utfCode = 0
  private var utfMinimum = 0

  private data class Saved(val x: Int = 0, val y: Int = 0, val fg: Int = DEFAULT, val bg: Int = DEFAULT, val flags: Int = 0)

  private enum class State { GROUND, ESCAPE, CSI, OSC, OSC_ESCAPE, CHARSET }

  private fun blankCell() = if (bg == DEFAULT) BLANK else Cell(bg = bg)
  private fun blankLine(): Array<Cell> = Array(columns) { BLANK }
  private fun erasedLine(): Array<Cell> = Array(columns) { blankCell() }

  /** Text the terminal must send back to the host (cursor position and device reports). */
  @Synchronized
  fun takeReply(): String = reply.toString().also { reply.setLength(0) }

  @Synchronized
  fun screen(scroll: Int = 0): Screen {
    val offset = if (savedPrimary != null) 0 else scroll.coerceIn(0, scrollback.size)
    val start = scrollback.size - offset
    val lines = List(rows) { row ->
      val index = start + row
      if (index < scrollback.size) scrollback[index].copyOf() else grid[index - scrollback.size].copyOf()
    }
    return Screen(lines, x, y + offset, cursorVisible && y + offset < rows, if (savedPrimary != null) 0 else scrollback.size)
  }

  @Synchronized
  fun text(): String = grid.joinToString("\n") { lineText(it) }

  @Synchronized
  fun scrollbackText(): List<String> = scrollback.map { lineText(it) }

  private fun lineText(line: Array<Cell>) = buildString {
    line.forEach { if (it.code != CONTINUATION) appendCodePoint(it.code) }
  }.trimEnd()

  @Synchronized
  fun feed(data: ByteArray, offset: Int = 0, length: Int = data.size) {
    for (index in offset until offset + length) decode(data[index].toInt() and 0xff)
  }

  fun feed(text: String) = text.toByteArray(Charsets.UTF_8).let { feed(it) }

  /** UTF-8 decoding that survives a character split across reads. */
  private fun decode(byte: Int) {
    if (utfRemaining > 0) {
      if (byte and 0xC0 == 0x80) {
        utfCode = (utfCode shl 6) or (byte and 0x3f)
        if (--utfRemaining == 0) {
          val valid = utfCode >= utfMinimum && utfCode <= 0x10FFFF && utfCode !in 0xD800..0xDFFF
          accept(if (valid) utfCode else REPLACEMENT)
        }
        return
      }
      utfRemaining = 0
      accept(REPLACEMENT)
    }
    when {
      byte < 0x80 -> accept(byte)
      byte and 0xE0 == 0xC0 -> begin(byte and 0x1f, 1, 0x80)
      byte and 0xF0 == 0xE0 -> begin(byte and 0x0f, 2, 0x800)
      byte and 0xF8 == 0xF0 -> begin(byte and 0x07, 3, 0x10000)
      else -> accept(REPLACEMENT)
    }
  }

  private fun begin(code: Int, remaining: Int, minimum: Int) {
    utfCode = code
    utfRemaining = remaining
    utfMinimum = minimum
  }

  private fun accept(code: Int) {
    when (state) {
      State.OSC -> {
        if (code == 7) state = State.GROUND else if (code == 27) state = State.OSC_ESCAPE
        return
      }
      State.OSC_ESCAPE -> {
        state = if (code == '\\'.code) State.GROUND else State.OSC
        return
      }
      else -> Unit
    }
    if (code < 32 || code == 127) {
      control(code)
      return
    }
    when (state) {
      State.GROUND -> print(code)
      State.ESCAPE -> escape(code)
      State.CSI -> if (code in 0x40..0x7e) {
        state = State.GROUND
        csi(code.toChar())
      } else if (parameters.length < 128) parameters.appendCodePoint(code)
      State.CHARSET -> state = State.GROUND
      State.OSC, State.OSC_ESCAPE -> Unit
    }
  }

  private fun control(code: Int) {
    when (code) {
      27 -> state = State.ESCAPE
      24, 26 -> state = State.GROUND
      8 -> { x = (x - 1).coerceAtLeast(0); wrapPending = false }
      9 -> { x = ((x / 8 + 1) * 8).coerceAtMost(columns - 1); wrapPending = false }
      10, 11, 12 -> lineFeed()
      13 -> { x = 0; wrapPending = false }
    }
  }

  private fun escape(code: Int) {
    state = State.GROUND
    when (code.toChar()) {
      '[' -> { state = State.CSI; parameters.setLength(0) }
      ']', 'P', '^', '_', 'X' -> state = State.OSC
      '(', ')', '*', '+', '#', '%' -> state = State.CHARSET
      '7' -> saved = Saved(x, y, fg, bg, flags)
      '8' -> restore(saved)
      'D' -> lineFeed()
      'E' -> { x = 0; lineFeed() }
      'M' -> if (y == top) scrollDown(1) else y = (y - 1).coerceAtLeast(0)
      'c' -> reset()
    }
  }

  private fun restore(value: Saved) {
    x = value.x.coerceIn(0, columns - 1)
    y = value.y.coerceIn(0, rows - 1)
    fg = value.fg
    bg = value.bg
    flags = value.flags
    wrapPending = false
  }

  private fun reset() {
    savedPrimary = null
    fg = DEFAULT; bg = DEFAULT; flags = 0
    grid = MutableList(rows) { blankLine() }
    x = 0; y = 0; top = 0; bottom = rows - 1
    wrapPending = false; autoWrap = true; insertMode = false
    cursorVisible = true; applicationCursorKeys = false; bracketedPaste = false
  }

  private fun print(code: Int) {
    val width = width(code)
    if (width == 0) return
    if (wrapPending) {
      x = 0
      lineFeed()
    }
    if (x + width > columns) {
      if (autoWrap) { x = 0; lineFeed() } else x = columns - width
    }
    val line = grid[y]
    if (insertMode) {
      for (column in columns - 1 downTo x + width) line[column] = line[column - width]
    }
    line[x] = Cell(code, fg, bg, flags)
    if (width == 2) line[x + 1] = Cell(CONTINUATION, fg, bg, flags)
    lastCode = code
    if (x + width >= columns) {
      x = columns - 1
      wrapPending = autoWrap
    } else x += width
  }

  private fun width(code: Int): Int {
    val type = Character.getType(code)
    if (type == Character.NON_SPACING_MARK.toInt() || type == Character.ENCLOSING_MARK.toInt() ||
      type == Character.FORMAT.toInt()
    ) return 0
    val wide = code in 0x1100..0x115F || code in 0x2E80..0xA4CF || code in 0xAC00..0xD7A3 ||
      code in 0xF900..0xFAFF || code in 0xFE30..0xFE4F || code in 0xFF00..0xFF60 || code in 0xFFE0..0xFFE6 ||
      code in 0x1F300..0x1F64F || code in 0x1F900..0x1F9FF || code in 0x20000..0x3FFFD
    return if (wide) 2 else 1
  }

  private fun lineFeed() {
    wrapPending = false
    if (y == bottom) scrollUp(1) else if (y < rows - 1) y++
  }

  private fun scrollUp(count: Int, from: Int = top) {
    repeat(count.coerceIn(0, bottom - from + 1)) {
      val removed = grid.removeAt(from)
      if (from == 0 && savedPrimary == null && scrollbackLimit > 0) {
        scrollback.addLast(removed)
        while (scrollback.size > scrollbackLimit) scrollback.removeFirst()
      }
      grid.add(bottom, erasedLine())
    }
  }

  private fun scrollDown(count: Int, from: Int = top) {
    repeat(count.coerceIn(0, bottom - from + 1)) {
      grid.removeAt(bottom)
      grid.add(from, erasedLine())
    }
  }

  private fun erase(row: Int, from: Int, until: Int) {
    for (column in from.coerceAtLeast(0) until until.coerceAtMost(columns)) grid[row][column] = blankCell()
  }

  private fun csi(final: Char) {
    val raw = parameters.toString()
    val prefix = raw.firstOrNull()?.takeIf { it in "<=>?" }
    val body = if (prefix != null) raw.drop(1) else raw
    // Sequences with intermediate bytes (such as cursor style) are not supported and are ignored.
    if (body.any { !it.isDigit() && it != ';' && it != ':' }) return
    val values = body.split(';', ':').map { it.toIntOrNull()?.coerceAtMost(9999) ?: 0 }
    fun value(index: Int, default: Int = 1) = values.getOrNull(index)?.takeIf { it > 0 } ?: default

    if (prefix == '?') {
      if (final == 'h' || final == 'l') values.forEach { privateMode(it, final == 'h') }
      return
    }
    if (prefix == '>') {
      if (final == 'c') reply.append("\u001b[>0;0;0c")
      return
    }
    if (prefix != null) return
    if (final != 'm' && final != 'b') wrapPending = false
    when (final) {
      'A' -> y = (y - value(0)).coerceAtLeast(if (y >= top) top else 0)
      'B', 'e' -> y = (y + value(0)).coerceAtMost(if (y <= bottom) bottom else rows - 1)
      'C', 'a' -> x = (x + value(0)).coerceAtMost(columns - 1)
      'D' -> x = (x - value(0)).coerceAtLeast(0)
      'E' -> { x = 0; y = (y + value(0)).coerceAtMost(rows - 1) }
      'F' -> { x = 0; y = (y - value(0)).coerceAtLeast(0) }
      'G', '`' -> x = (value(0) - 1).coerceIn(0, columns - 1)
      'd' -> y = (value(0) - 1).coerceIn(0, rows - 1)
      'H', 'f' -> {
        y = (value(0) - 1).coerceIn(0, rows - 1)
        x = (value(1) - 1).coerceIn(0, columns - 1)
      }
      'J' -> when (values.first()) {
        0 -> { erase(y, x, columns); for (row in y + 1 until rows) erase(row, 0, columns) }
        1 -> { for (row in 0 until y) erase(row, 0, columns); erase(y, 0, x + 1) }
        2 -> for (row in 0 until rows) erase(row, 0, columns)
        3 -> scrollback.clear()
      }
      'K' -> when (values.first()) {
        0 -> erase(y, x, columns)
        1 -> erase(y, 0, x + 1)
        2 -> erase(y, 0, columns)
      }
      'L' -> if (y in top..bottom) { scrollDown(value(0), y); x = 0 }
      'M' -> if (y in top..bottom) {
        repeat(value(0).coerceAtMost(bottom - y + 1)) { grid.removeAt(y); grid.add(bottom, erasedLine()) }
        x = 0
      }
      'P' -> {
        val count = value(0).coerceAtMost(columns - x)
        for (column in x until columns) grid[y][column] = if (column + count < columns) grid[y][column + count] else blankCell()
      }
      '@' -> {
        val count = value(0).coerceAtMost(columns - x)
        for (column in columns - 1 downTo x + count) grid[y][column] = grid[y][column - count]
        erase(y, x, x + count)
      }
      'X' -> erase(y, x, x + value(0))
      'S' -> scrollUp(value(0))
      'T' -> scrollDown(value(0))
      'b' -> repeat(value(0).coerceAtMost(columns * rows)) { print(lastCode) }
      'I' -> repeat(value(0).coerceAtMost(columns)) { control(9) }
      'Z' -> repeat(value(0).coerceAtMost(columns)) { x = ((x - 1).coerceAtLeast(0) / 8) * 8 }
      'r' -> {
        val newTop = value(0) - 1
        val newBottom = value(1, rows).coerceAtMost(rows) - 1
        if (newTop < newBottom) { top = newTop; bottom = newBottom; x = 0; y = 0 }
      }
      'm' -> graphics(values)
      'h' -> if (4 in values) insertMode = true
      'l' -> if (4 in values) insertMode = false
      's' -> saved = Saved(x, y, fg, bg, flags)
      'u' -> restore(saved)
      'n' -> if (values.first() == 6) reply.append("\u001b[${y + 1};${x + 1}R") else if (values.first() == 5) reply.append("\u001b[0n")
      'c' -> reply.append("\u001b[?1;2c")
    }
  }

  private fun privateMode(mode: Int, on: Boolean) {
    when (mode) {
      1 -> applicationCursorKeys = on
      7 -> autoWrap = on
      25 -> cursorVisible = on
      47, 1047 -> alternate(on)
      1048 -> if (on) alternateSaved = Saved(x, y, fg, bg, flags) else restore(alternateSaved)
      1049 -> if (on) {
        if (savedPrimary == null) alternateSaved = Saved(x, y, fg, bg, flags)
        alternate(true)
      } else if (savedPrimary != null) {
        alternate(false)
        restore(alternateSaved)
      }
      2004 -> bracketedPaste = on
    }
  }

  private fun alternate(on: Boolean) {
    if (on && savedPrimary == null) {
      savedPrimary = grid
      grid = MutableList(rows) { blankLine() }
    } else if (!on) {
      savedPrimary?.let { grid = it }
      savedPrimary = null
    }
    top = 0
    bottom = rows - 1
  }

  private fun graphics(values: List<Int>) {
    var index = 0
    fun extended(): Int? {
      val kind = values.getOrNull(index + 1)
      if (kind == 5) {
        val colour = values.getOrNull(index + 2)
        index += 2
        return colour?.takeIf { it in 0..255 }
      }
      if (kind == 2) {
        val red = values.getOrNull(index + 2)
        val green = values.getOrNull(index + 3)
        val blue = values.getOrNull(index + 4)
        index += 4
        if (red == null || green == null || blue == null) return null
        return RGB or (red.coerceAtMost(255) shl 16) or (green.coerceAtMost(255) shl 8) or blue.coerceAtMost(255)
      }
      return null
    }
    while (index < values.size) {
      when (val code = values[index]) {
        0 -> { fg = DEFAULT; bg = DEFAULT; flags = 0 }
        1 -> flags = flags or BOLD
        2 -> flags = flags or DIM
        3 -> flags = flags or ITALIC
        4 -> flags = flags or UNDERLINE
        7 -> flags = flags or INVERSE
        22 -> flags = flags and (BOLD or DIM).inv()
        23 -> flags = flags and ITALIC.inv()
        24 -> flags = flags and UNDERLINE.inv()
        27 -> flags = flags and INVERSE.inv()
        in 30..37 -> fg = code - 30
        38 -> fg = extended() ?: fg
        39 -> fg = DEFAULT
        in 40..47 -> bg = code - 40
        48 -> bg = extended() ?: bg
        49 -> bg = DEFAULT
        in 90..97 -> fg = code - 82
        in 100..107 -> bg = code - 92
      }
      index++
    }
  }

  @Synchronized
  fun resize(newColumns: Int, newRows: Int) {
    val width = newColumns.coerceIn(2, MAX_SIZE)
    val height = newRows.coerceIn(2, MAX_SIZE)
    if (width == columns && height == rows) return
    fun fit(line: Array<Cell>) = Array(width) { line.getOrNull(it) ?: BLANK }
    fun fitScreen(screen: MutableList<Array<Cell>>, cursorRow: Int, keepHistory: Boolean): Pair<MutableList<Array<Cell>>, Int> {
      var row = cursorRow
      val lines = screen.map(::fit).toMutableList()
      while (lines.size > height) {
        if (row < lines.size - 1) lines.removeAt(lines.size - 1)
        else {
          val removed = lines.removeAt(0)
          if (keepHistory) scrollback.addLast(removed)
          row--
        }
      }
      columns = width
      while (lines.size < height) lines.add(blankLine())
      return lines to row.coerceIn(0, height - 1)
    }
    val primary = savedPrimary
    val (lines, row) = fitScreen(grid, y, primary == null)
    grid = lines
    y = row
    if (primary != null) savedPrimary = fitScreen(primary, alternateSaved.y, true).first
    while (scrollback.size > scrollbackLimit) scrollback.removeFirst()
    for (index in scrollback.indices) scrollback[index] = fit(scrollback[index])
    columns = width
    rows = height
    x = x.coerceAtMost(columns - 1)
    top = 0
    bottom = rows - 1
    wrapPending = false
  }

  companion object {
    const val DEFAULT = -1
    const val RGB = 0x1000000
    const val BOLD = 1
    const val DIM = 2
    const val ITALIC = 4
    const val UNDERLINE = 8
    const val INVERSE = 16
    const val CONTINUATION = 0
    private const val REPLACEMENT = 0xFFFD
    private const val MAX_SIZE = 500
    private val BLANK = Cell()
  }
}

enum class TerminalKey { ENTER, BACKSPACE, TAB, ESCAPE, UP, DOWN, LEFT, RIGHT, HOME, END, PAGE_UP, PAGE_DOWN, DELETE }

object TerminalInput {
  fun key(key: TerminalKey, applicationCursor: Boolean): String {
    val cursor = if (applicationCursor) "\u001bO" else "\u001b["
    return when (key) {
      TerminalKey.ENTER -> "\r"
      TerminalKey.BACKSPACE -> "\u007f"
      TerminalKey.TAB -> "\t"
      TerminalKey.ESCAPE -> "\u001b"
      TerminalKey.UP -> "${cursor}A"
      TerminalKey.DOWN -> "${cursor}B"
      TerminalKey.RIGHT -> "${cursor}C"
      TerminalKey.LEFT -> "${cursor}D"
      TerminalKey.HOME -> "${cursor}H"
      TerminalKey.END -> "${cursor}F"
      TerminalKey.PAGE_UP -> "\u001b[5~"
      TerminalKey.PAGE_DOWN -> "\u001b[6~"
      TerminalKey.DELETE -> "\u001b[3~"
    }
  }

  /** The control character for Ctrl plus [character], or the text unchanged when there is none. */
  fun control(character: Char): String = when (val upper = character.uppercaseChar()) {
    in '@'..'_' -> (upper.code - 64).toChar().toString()
    ' ' -> "\u0000"
    '?' -> "\u007f"
    else -> character.toString()
  }

  fun paste(text: String, bracketed: Boolean): String {
    val normalised = text.replace("\r\n", "\r").replace('\n', '\r')
    // Escape characters are removed so pasted text cannot end bracketed paste early.
    return if (bracketed) "\u001b[200~" + normalised.replace("\u001b", "") + "\u001b[201~" else normalised
  }
}

object TerminalPalette {
  private val basic = intArrayOf(
    0x000000, 0xCD3131, 0x0DBC79, 0xE5E510, 0x2472C8, 0xBC3FBC, 0x11A8CD, 0xE5E5E5,
    0x767676, 0xF14C4C, 0x23D18B, 0xF5F543, 0x3B8EEA, 0xD670D6, 0x29B8DB, 0xFFFFFF,
  )

  /** 0xRRGGBB for a cell colour, or [fallback] for the default colour. */
  fun rgb(colour: Int, fallback: Int): Int = when {
    colour < 0 -> fallback
    colour >= VtTerminal.RGB -> colour and 0xFFFFFF
    colour < 16 -> basic[colour]
    colour < 232 -> {
      val index = colour - 16
      fun level(value: Int) = if (value == 0) 0 else 55 + value * 40
      (level(index / 36) shl 16) or (level(index / 6 % 6) shl 8) or level(index % 6)
    }
    else -> (8 + (colour.coerceAtMost(255) - 232) * 10).let { (it shl 16) or (it shl 8) or it }
  }
}
