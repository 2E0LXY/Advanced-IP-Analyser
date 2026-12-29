package uk.co.twoe0lxy.ipanalyser.ui.main

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.Shader
import kotlin.math.cos
import kotlin.math.sin
import uk.co.twoe0lxy.ipanalyser.data.survey.Geometry
import uk.co.twoe0lxy.ipanalyser.data.survey.HeatCell
import uk.co.twoe0lxy.ipanalyser.data.survey.Heatmap
import uk.co.twoe0lxy.ipanalyser.data.survey.Point
import uk.co.twoe0lxy.ipanalyser.data.survey.Room
import uk.co.twoe0lxy.ipanalyser.data.survey.Survey

/** Everything that can appear on a plan. Empty parts are simply not drawn. */
data class Plan(
  val rooms: List<Room> = emptyList(),
  val cells: List<List<HeatCell>> = emptyList(),
  val path: List<Point> = emptyList(),
  val outline: List<Point> = emptyList(),
  val samples: List<Point> = emptyList(),
  val position: Point? = null,
  val heading: Double? = null,
  val weakest: Point? = null,
  val north: Double? = null,
  val marker: Pair<Point, Point>? = null,
)

/** Draws plans on an Android canvas, so the screen and the shared PNG look the same. */
object PlanRenderer {
  private const val OUTLINE = 0xFFF3F5FF.toInt()
  private const val ACCENT = 0xFF64D8FF.toInt()

  fun draw(canvas: Canvas, area: RectF, plan: Plan, unit: Float) {
    val points = plan.rooms.flatMap { it.polygon } + plan.path + plan.outline + plan.samples +
      listOfNotNull(plan.position, plan.marker?.first)
    if (points.isEmpty()) return
    val minX = points.minOf { it.x }
    val maxX = points.maxOf { it.x }
    val minY = points.minOf { it.y }
    val maxY = points.maxOf { it.y }
    val margin = 24 * unit
    val scale = minOf(
      (area.width() - 2 * margin) / maxOf(maxX - minX, 4.0),
      (area.height() - 2 * margin) / maxOf(maxY - minY, 4.0),
    )
    fun x(p: Point) = (area.centerX() + (p.x - (minX + maxX) / 2) * scale).toFloat()
    fun y(p: Point) = (area.centerY() - (p.y - (minY + maxY) / 2) * scale).toFloat()
    fun shape(corners: List<Point>, close: Boolean) = Path().apply {
      corners.forEachIndexed { i, p -> if (i == 0) moveTo(x(p), y(p)) else lineTo(x(p), y(p)) }
      if (close) close()
    }
    val fill = Paint(Paint.ANTI_ALIAS_FLAG)
    val stroke = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    val text = Paint(Paint.ANTI_ALIAS_FLAG).apply {
      color = OUTLINE
      textSize = 12 * unit
      textAlign = Paint.Align.CENTER
      setShadowLayer(3 * unit, 0f, 0f, 0xFF000000.toInt())
    }

    plan.rooms.forEachIndexed { index, room ->
      canvas.save()
      canvas.clipPath(shape(room.polygon, true))
      plan.cells.getOrNull(index).orEmpty().forEach { cell ->
        val half = cell.size / 2
        // A slight overlap hides seams between neighbouring cells.
        val box = RectF(x(Point(cell.x - half, cell.y)), y(Point(cell.x, cell.y + half)),
          x(Point(cell.x + half, cell.y)) + 1f, y(Point(cell.x, cell.y - half)) + 1f)
        fill.color = cell.dbm?.let(Heatmap::colour) ?: 0xFF4A4F5C.toInt()
        canvas.drawRect(box, fill)
        if (cell.dbm == null) {
          stroke.color = 0xFF9AA0AE.toInt()
          stroke.strokeWidth = unit
          canvas.drawLine(box.left, box.bottom, box.right, box.top, stroke)
        }
      }
      canvas.restore()
      stroke.color = OUTLINE
      stroke.strokeWidth = 2.5f * unit
      canvas.drawPath(shape(room.polygon, true), stroke)
      val centre = Point(room.polygon.map { it.x }.average(), room.polygon.map { it.y }.average())
      canvas.drawText(room.name, x(centre), y(centre), text)
    }

    if (plan.path.size > 1) {
      stroke.color = 0x99AC6CFF.toInt()
      stroke.strokeWidth = 3 * unit
      canvas.drawPath(shape(plan.path, false), stroke)
    }
    if (plan.outline.size > 2) {
      stroke.color = OUTLINE
      stroke.strokeWidth = 3 * unit
      canvas.drawPath(shape(plan.outline, true), stroke)
      Geometry.wallLengths(plan.outline).forEachIndexed { i, length ->
        val middle = (plan.outline[i] + plan.outline[(i + 1) % plan.outline.size]) * 0.5
        canvas.drawText("${i + 1}: ${Geometry.metres(length)}", x(middle), y(middle), text)
      }
    }
    fill.color = 0xFF47E58A.toInt()
    plan.samples.forEach { canvas.drawCircle(x(it), y(it), 3 * unit, fill) }
    plan.weakest?.let {
      stroke.color = 0xFF000000.toInt()
      stroke.strokeWidth = 5 * unit
      canvas.drawCircle(x(it), y(it), 8 * unit, stroke)
      stroke.color = 0xFFFFFFFF.toInt()
      stroke.strokeWidth = 2.5f * unit
      canvas.drawCircle(x(it), y(it), 8 * unit, stroke)
      canvas.drawText("Weakest", x(it), y(it) - 12 * unit, text)
    }
    fun arrow(at: Point, bearing: Double, length: Float, colour: Int) {
      val dx = (sin(bearing) * length).toFloat()
      val dy = (-cos(bearing) * length).toFloat()
      stroke.color = colour
      stroke.strokeWidth = 3 * unit
      canvas.drawLine(x(at), y(at), x(at) + dx, y(at) + dy, stroke)
      fill.color = colour
      canvas.drawCircle(x(at) + dx, y(at) + dy, 3.5f * unit, fill)
    }
    plan.marker?.let { (corner, towards) ->
      arrow(corner, kotlin.math.atan2(towards.x - corner.x, towards.y - corner.y), 36 * unit, 0xFFFF8B4C.toInt())
      fill.color = 0xFFFF8B4C.toInt()
      canvas.drawCircle(x(corner), y(corner), 8 * unit, fill)
    }
    plan.position?.let {
      fill.color = ACCENT
      canvas.drawCircle(x(it), y(it), 7 * unit, fill)
      plan.heading?.let { heading -> arrow(it, heading, 22 * unit, ACCENT) }
    }
    plan.north?.let { north ->
      val cx = area.right - 30 * unit
      val cy = area.top + 34 * unit
      val dx = (sin(north) * 18 * unit).toFloat()
      val dy = (-cos(north) * 18 * unit).toFloat()
      stroke.color = 0xFFFF6B6B.toInt()
      stroke.strokeWidth = 2 * unit
      canvas.drawLine(cx - dx, cy - dy, cx + dx, cy + dy, stroke)
      fill.color = 0xFFFF6B6B.toInt()
      canvas.drawCircle(cx + dx, cy + dy, 3 * unit, fill)
      canvas.drawText("N approx.", cx, cy + 32 * unit, text)
    }
  }

  fun legend(canvas: Canvas, area: RectF, unit: Float) {
    val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    val bar = RectF(area.left, area.top, area.right, area.top + 12 * unit)
    val colours = intArrayOf(Heatmap.colour(-90.0), Heatmap.colour(-60.0), Heatmap.colour(-30.0))
    paint.shader = LinearGradient(bar.left, 0f, bar.right, 0f, colours, null, Shader.TileMode.CLAMP)
    canvas.drawRect(bar, paint)
    paint.shader = null
    paint.color = OUTLINE
    paint.textSize = 11 * unit
    val ticks = listOf(-90, -75, -60, -45, -30)
    ticks.forEachIndexed { i, dbm ->
      paint.textAlign = when (i) {
        0 -> Paint.Align.LEFT
        ticks.lastIndex -> Paint.Align.RIGHT
        else -> Paint.Align.CENTER
      }
      canvas.drawText(if (i == 0) "$dbm dBm weak" else if (i == ticks.lastIndex) "strong $dbm" else "$dbm",
        bar.left + bar.width() * i / ticks.lastIndex, bar.bottom + 14 * unit, paint)
    }
    paint.textAlign = Paint.Align.LEFT
    canvas.drawText("Grey hatching: not measured (over 3 m from any reading)", area.left, bar.bottom + 30 * unit, paint)
  }

  fun png(survey: Survey, cells: List<List<HeatCell>>, includeLocation: Boolean): Bitmap {
    val width = 1600
    val unit = 3f
    val lines = mutableListOf<String>()
    survey.rooms.forEach { room ->
      val stats = Heatmap.stats(room.samples)
      lines += "${room.name}: " + if (stats == null) "no readings"
      else "min ${stats.min}, average ${stats.average}, max ${stats.max} dBm (${stats.count} readings)"
    }
    survey.anchor?.takeIf { includeLocation }?.let {
      lines += "Survey location %.5f, %.5f (±%.0f m)".format(it.latitude, it.longitude, it.accuracyMetres)
    }
    val bitmap = Bitmap.createBitmap(width, 1800 + lines.size * 48, Bitmap.Config.ARGB_8888)
    val canvas = Canvas(bitmap)
    canvas.drawColor(0xFF070A17.toInt())
    val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = OUTLINE; textSize = 48f }
    canvas.drawText("Wi-Fi heatmap: ${survey.ssid}".take(60), 40f, 70f, paint)
    draw(canvas, RectF(0f, 100f, width.toFloat(), 1600f),
      Plan(rooms = survey.rooms, cells = cells, weakest = Heatmap.weakest(survey.rooms)?.position,
        north = survey.northBearing), unit)
    legend(canvas, RectF(40f, 1620f, width - 40f, 1760f), unit)
    paint.textSize = 34f
    lines.forEachIndexed { i, line -> canvas.drawText(line, 40f, 1790f + i * 48, paint) }
    return bitmap
  }
}
