package uk.co.twoe0lxy.ipanalyser.ui.main.servers

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
internal fun Panel(onClick: (() -> Unit)? = null, content: @Composable ColumnScope.() -> Unit) {
  Card(
    Modifier.fillMaxWidth().padding(vertical = 4.dp).then(if (onClick == null) Modifier else Modifier.clickable(onClick = onClick)),
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    border = BorderStroke(1.dp, MaterialTheme.colorScheme.surfaceVariant),
    shape = RoundedCornerShape(10.dp),
  ) {
    Column(Modifier.fillMaxWidth().padding(12.dp), content = content)
  }
}

@Composable
internal fun Heading(text: String) = Text(text, fontWeight = FontWeight.Bold, modifier = Modifier.padding(vertical = 2.dp))

@Composable
internal fun Note(text: String) = Text(text, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)

@Composable
internal fun ErrorText(text: String) = Text(text, color = MaterialTheme.colorScheme.tertiary, fontSize = 13.sp)

@Composable
internal fun Value(label: String, value: String) {
  Row(Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
    Text(label, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, modifier = Modifier.weight(0.4f))
    Text(value, fontSize = 12.sp, modifier = Modifier.weight(0.6f))
  }
}

internal const val NOT_AVAILABLE = "Not available"

internal fun percentText(value: Double?): String = if (value == null) NOT_AVAILABLE else "%.0f %%".format(value)

internal fun bytesText(value: Long?): String {
  if (value == null) return NOT_AVAILABLE
  var scaled = value.toDouble()
  val units = listOf("B", "KB", "MB", "GB", "TB", "PB")
  var index = 0
  while (scaled >= 1024 && index < units.lastIndex) {
    scaled /= 1024
    index++
  }
  return if (index == 0) "$value B" else "%.1f %s".format(scaled, units[index])
}

internal fun rateText(value: Double?): String = if (value == null) NOT_AVAILABLE else "${bytesText(value.toLong())}/s"

internal fun usageText(used: Long?, total: Long?): String = when {
  total == null || used == null -> NOT_AVAILABLE
  total == 0L -> "None configured"
  else -> "${bytesText(used)} of ${bytesText(total)}"
}

internal fun uptimeText(seconds: Long?): String = if (seconds == null) NOT_AVAILABLE
else "${seconds / 86400} d ${seconds / 3600 % 24} h ${seconds / 60 % 60} min"

internal fun loadText(load: List<Double>?): String = load?.joinToString("  ") { "%.2f".format(it) } ?: NOT_AVAILABLE
