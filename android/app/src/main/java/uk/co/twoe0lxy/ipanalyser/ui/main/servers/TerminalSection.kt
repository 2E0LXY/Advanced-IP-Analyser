package uk.co.twoe0lxy.ipanalyser.ui.main.servers

import android.content.ClipData
import android.content.ClipboardManager
import android.graphics.Paint
import android.graphics.Typeface
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.Orientation
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.draggable
import androidx.compose.foundation.gestures.rememberDraggableState
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.isCtrlPressed
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.key.utf16CodePoint
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import uk.co.twoe0lxy.ipanalyser.data.servers.TerminalInput
import uk.co.twoe0lxy.ipanalyser.data.servers.TerminalKey
import uk.co.twoe0lxy.ipanalyser.data.servers.TerminalPalette
import uk.co.twoe0lxy.ipanalyser.data.servers.VtTerminal

/** Held in the hidden field so that a backspace on the on-screen keyboard can be seen. */
private const val SENTINEL = "    "
private const val FOREGROUND = 0xE5E5E5
private const val BACKGROUND = 0x05070F

@Composable
internal fun TerminalSection(model: ServersViewModel, id: String) {
  LaunchedEffect(id) { if (model.terminal == null) model.startTerminal(id) }
  val state = model.terminal ?: return
  val context = LocalContext.current
  val keyboard = LocalSoftwareKeyboardController.current
  val focus = remember { FocusRequester() }
  var input by remember { mutableStateOf(TextFieldValue(SENTINEL, TextRange(SENTINEL.length))) }
  var control by remember { mutableStateOf(false) }
  var scroll by remember(state) { mutableIntStateOf(0) }
  var dragged by remember { mutableFloatStateOf(0f) }

  fun type(text: String) {
    if (text.isEmpty()) return
    scroll = 0
    if (control) {
      control = false
      model.send(TerminalInput.control(text.first()) + text.drop(1))
    } else model.send(text)
  }
  fun press(key: TerminalKey) {
    scroll = 0
    control = false
    model.send(TerminalInput.key(key, state.terminal.applicationCursorKeys))
  }
  fun showKeyboard() {
    focus.requestFocus()
    keyboard?.show()
  }

  val textSize = with(LocalDensity.current) { 12.sp.toPx() }
  val paint = remember(textSize) {
    Paint(Paint.ANTI_ALIAS_FLAG).apply {
      typeface = Typeface.MONOSPACE
      this.textSize = textSize
    }
  }
  val cellWidth = paint.measureText("M")
  val lineHeight = paint.fontMetrics.let { it.descent - it.ascent }

  Column(Modifier.fillMaxSize()) {
    Note(state.status)
    Row(Modifier.horizontalScroll(rememberScrollState())) {
      KeyButton("Keyboard") { showKeyboard() }
      KeyButton(if (control) "[Ctrl]" else "Ctrl") { control = !control }
      KeyButton("Esc") { press(TerminalKey.ESCAPE) }
      KeyButton("Tab") { press(TerminalKey.TAB) }
      KeyButton("←") { press(TerminalKey.LEFT) }
      KeyButton("↑") { press(TerminalKey.UP) }
      KeyButton("↓") { press(TerminalKey.DOWN) }
      KeyButton("→") { press(TerminalKey.RIGHT) }
      listOf("|", "/", "-", "~").forEach { symbol -> KeyButton(symbol) { type(symbol) } }
      KeyButton("Home") { press(TerminalKey.HOME) }
      KeyButton("End") { press(TerminalKey.END) }
      KeyButton("PgUp") { press(TerminalKey.PAGE_UP) }
      KeyButton("PgDn") { press(TerminalKey.PAGE_DOWN) }
      KeyButton("Paste") {
        val clip = context.getSystemService(ClipboardManager::class.java).primaryClip
        val text = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
        if (text.isNotEmpty()) model.send(TerminalInput.paste(text.take(65_536), state.terminal.bracketedPaste))
      }
      KeyButton("Copy screen") {
        context.getSystemService(ClipboardManager::class.java)
          .setPrimaryClip(ClipData.newPlainText("Terminal", state.terminal.text().trimEnd()))
      }
      if (!state.open) KeyButton("Reconnect") {
        model.closeTerminal()
        model.startTerminal(id)
      }
    }
    BasicTextField(
      value = input,
      onValueChange = { changed ->
        val kept = changed.text.commonPrefixWith(SENTINEL).length
        repeat(SENTINEL.length - kept) { press(TerminalKey.BACKSPACE) }
        type(changed.text.substring(kept).replace('\n', '\r'))
        input = TextFieldValue(SENTINEL, TextRange(SENTINEL.length))
      },
      keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
      modifier = Modifier.size(1.dp).alpha(0f).focusRequester(focus).onPreviewKeyEvent { event ->
        if (event.type != KeyEventType.KeyDown) return@onPreviewKeyEvent false
        val special = when (event.key) {
          Key.Enter, Key.NumPadEnter -> TerminalKey.ENTER
          Key.Backspace -> TerminalKey.BACKSPACE
          Key.Delete -> TerminalKey.DELETE
          Key.Tab -> TerminalKey.TAB
          Key.Escape -> TerminalKey.ESCAPE
          Key.DirectionUp -> TerminalKey.UP
          Key.DirectionDown -> TerminalKey.DOWN
          Key.DirectionLeft -> TerminalKey.LEFT
          Key.DirectionRight -> TerminalKey.RIGHT
          Key.MoveHome -> TerminalKey.HOME
          Key.MoveEnd -> TerminalKey.END
          Key.PageUp -> TerminalKey.PAGE_UP
          Key.PageDown -> TerminalKey.PAGE_DOWN
          else -> null
        }
        if (special != null) {
          press(special)
          true
        } else if (event.isCtrlPressed) {
          // With Ctrl held the event often carries no character, so derive it from the key code.
          val code = event.nativeKeyEvent.getUnicodeChar(0).takeIf { it > 0 } ?: event.utf16CodePoint
          if (code > 0) {
            model.send(TerminalInput.control(code.toChar()))
            true
          } else false
        } else false
      },
    )
    BoxWithConstraints(Modifier.weight(1f).fillMaxWidth().background(Color(0xFF000000 or BACKGROUND.toLong()))) {
      val columns = (constraints.maxWidth / cellWidth).toInt()
      val rows = (constraints.maxHeight / lineHeight).toInt()
      LaunchedEffect(state, columns, rows) { if (columns >= 2 && rows >= 2) model.resizeTerminal(columns, rows) }
      val drag = rememberDraggableState { delta ->
        dragged += delta
        val lines = (dragged / lineHeight).toInt()
        if (lines != 0) {
          dragged -= lines * lineHeight
          scroll = (scroll + lines).coerceIn(0, state.terminal.screen().scrollbackSize)
        }
      }
      Canvas(
        Modifier.fillMaxSize()
          .draggable(drag, Orientation.Vertical)
          .pointerInput(Unit) { detectTapGestures { showKeyboard() } },
      ) {
        state.revision // Redraw when more output arrives.
        val screen = state.terminal.screen(scroll)
        drawIntoCanvas { canvas ->
          val native = canvas.nativeCanvas
          screen.lines.forEachIndexed { row, line ->
            val y = row * lineHeight
            line.forEachIndexed { column, cell ->
              val x = column * cellWidth
              val cursor = screen.cursorVisible && row == screen.cursorRow && column == screen.cursorColumn
              val inverse = (cell.flags and VtTerminal.INVERSE != 0) != cursor
              val bright = if (cell.flags and VtTerminal.BOLD != 0 && cell.fg in 0..7) cell.fg + 8 else cell.fg
              var foreground = TerminalPalette.rgb(bright, FOREGROUND)
              var background = TerminalPalette.rgb(cell.bg, BACKGROUND)
              if (inverse) foreground = background.also { background = foreground }
              if (background != BACKGROUND) {
                paint.color = opaque(background)
                native.drawRect(x, y, x + cellWidth + 0.5f, y + lineHeight, paint)
              }
              if (cell.code != VtTerminal.CONTINUATION && (cell.code != 32 || cell.flags and VtTerminal.UNDERLINE != 0)) {
                paint.color = opaque(foreground)
                if (cell.flags and VtTerminal.DIM != 0) paint.alpha = 150
                paint.isFakeBoldText = cell.flags and VtTerminal.BOLD != 0
                paint.textSkewX = if (cell.flags and VtTerminal.ITALIC != 0) -0.2f else 0f
                paint.isUnderlineText = cell.flags and VtTerminal.UNDERLINE != 0
                native.drawText(String(Character.toChars(cell.code)), x, y - paint.fontMetrics.ascent, paint)
              }
            }
          }
        }
      }
    }
  }
}

private fun opaque(rgb: Int): Int = rgb or (0xFF shl 24)

@Composable
private fun KeyButton(label: String, onClick: () -> Unit) {
  TextButton(onClick = onClick, contentPadding = PaddingValues(horizontal = 8.dp)) { Text(label) }
}
