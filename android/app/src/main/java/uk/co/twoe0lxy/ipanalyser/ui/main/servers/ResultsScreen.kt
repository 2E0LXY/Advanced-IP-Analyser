package uk.co.twoe0lxy.ipanalyser.ui.main.servers

import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.sp

@Composable
internal fun ResultsScreen(model: ServersViewModel) {
  val run = model.run
  // Output is split into blocks so that a large result is only laid out as it is scrolled into view.
  val blocks = remember(run.results) {
    run.results.mapValues { (_, value) ->
      listOfNotNull(value.result?.output, value.result?.errors)
        .filter { it.isNotEmpty() }
        .flatMap { text -> text.trimEnd().lines().flatMap { it.chunked(1000).ifEmpty { listOf("") } }.chunked(40) }
        .map { it.joinToString("\n") }
    }
  }
  LazyColumn(Modifier.fillMaxSize()) {
    item {
      Text(run.command, fontFamily = FontFamily.Monospace, fontSize = 12.sp, maxLines = 6)
      if (run.running) {
        LinearProgressIndicator(Modifier.fillMaxWidth())
        OutlinedButton(onClick = model::stopRun, modifier = Modifier.fillMaxWidth()) { Text("Cancel") }
        Note("Cancelling closes the connections. A command already started may carry on at the server.")
      }
    }
    run.targets.forEach { target ->
      val result = run.results[target.id]
      item {
        Heading(target.name)
        Note(result?.summary ?: if (run.running) "Waiting or running…" else "Cancelled")
      }
      items(blocks[target.id].orEmpty()) { block ->
        SelectionContainer { Text(block, fontFamily = FontFamily.Monospace, fontSize = 11.sp) }
      }
    }
  }
}
