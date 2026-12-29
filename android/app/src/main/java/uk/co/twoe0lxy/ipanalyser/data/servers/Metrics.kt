package uk.co.twoe0lxy.ipanalyser.data.servers

enum class RemoteOs(val label: String) { LINUX("Linux"), MACOS("macOS"), FREEBSD("FreeBSD"), WINDOWS("Windows") }

/** Cumulative CPU time. */
data class CpuTicks(val busy: Long, val total: Long)

data class RawDisk(val mount: String, val device: String, val usedBytes: Long, val totalBytes: Long)

/** Cumulative bytes: read/written for disks, received/sent for network interfaces. */
data class Counters(val first: Long, val second: Long)

data class RawProcess(
  val pid: Long,
  val name: String,
  val memoryBytes: Long?,
  /** Cumulative CPU time in clock ticks (Linux) or seconds (Windows). */
  val cpuTime: Double? = null,
  /** A percentage reported by the server itself (macOS, FreeBSD). */
  val cpuPercent: Double? = null,
)

/** One reading. Anything the server did not report is null or empty. */
data class RawSample(
  val cpu: CpuTicks? = null,
  val cores: List<CpuTicks> = emptyList(),
  val cpuPercent: Double? = null,
  val corePercents: List<Double> = emptyList(),
  val load: List<Double>? = null,
  val uptimeSeconds: Long? = null,
  val memoryTotal: Long? = null,
  val memoryUsed: Long? = null,
  val swapTotal: Long? = null,
  val swapUsed: Long? = null,
  val disks: List<RawDisk> = emptyList(),
  val diskCounters: Map<String, Counters> = emptyMap(),
  val wholeDisks: Set<String> = emptySet(),
  val interfaces: Map<String, Counters> = emptyMap(),
  val tcpConnections: Int? = null,
  val processes: List<RawProcess> = emptyList(),
)

data class DiskUse(
  val mount: String,
  val usedBytes: Long,
  val totalBytes: Long,
  val readRate: Double?,
  val writeRate: Double?,
)

data class InterfaceUse(val name: String, val received: Long, val sent: Long, val receiveRate: Double?, val sendRate: Double?)

data class ProcessUse(val pid: Long, val name: String, val cpuPercent: Double?, val memoryBytes: Long?)

data class Metrics(
  val cpuPercent: Double?,
  val corePercents: List<Double?>,
  val load: List<Double>?,
  val uptimeSeconds: Long?,
  val memoryTotal: Long?,
  val memoryUsed: Long?,
  val swapTotal: Long?,
  val swapUsed: Long?,
  val disks: List<DiskUse>,
  val diskReadRate: Double?,
  val diskWriteRate: Double?,
  val interfaces: List<InterfaceUse>,
  val tcpConnections: Int?,
  val processes: List<ProcessUse>,
) {
  val memoryPercent: Double? get() = percent(memoryUsed, memoryTotal)
  val receiveRate: Double? get() = interfaces.mapNotNull { it.receiveRate }.takeIf { it.isNotEmpty() }?.sum()
  val sendRate: Double? get() = interfaces.mapNotNull { it.sendRate }.takeIf { it.isNotEmpty() }?.sum()

  private fun percent(used: Long?, total: Long?) =
    if (used == null || total == null || total <= 0) null else used * 100.0 / total
}

object Rates {
  /** Per second, or null without a usable pair of readings (including after a counter reset). */
  fun perSecond(previous: Long?, current: Long?, seconds: Double): Double? =
    if (previous == null || current == null || seconds <= 0 || current < previous) null
    else (current - previous) / seconds

  fun cpuPercent(previous: CpuTicks?, current: CpuTicks?): Double? {
    if (previous == null || current == null) return null
    val total = current.total - previous.total
    val busy = current.busy - previous.busy
    return if (total <= 0 || busy < 0 || busy > total) null else busy * 100.0 / total
  }

  fun compute(previous: RawSample?, current: RawSample, seconds: Double): Metrics {
    val coreCount = current.cores.size
    val totalTicks = if (previous?.cpu != null && current.cpu != null) current.cpu.total - previous.cpu.total else 0L
    val before = previous?.processes?.associateBy { it.pid }.orEmpty()

    fun processPercent(process: RawProcess): Double? {
      process.cpuPercent?.let { return it }
      val now = process.cpuTime ?: return null
      val earlier = before[process.pid]?.takeIf { it.name == process.name }?.cpuTime ?: return null
      if (now < earlier) return null
      // Like top: 100 % means one whole core.
      return if (current.cpu != null) {
        if (totalTicks <= 0 || coreCount == 0) null else (now - earlier) * 100.0 * coreCount / totalTicks
      } else if (seconds > 0) (now - earlier) * 100.0 / seconds else null
    }

    fun diskRate(name: String, pick: (Counters) -> Long): Double? =
      perSecond(previous?.diskCounters?.get(name)?.let(pick), current.diskCounters[name]?.let(pick), seconds)

    fun totalDiskRate(pick: (Counters) -> Long): Double? =
      current.wholeDisks.mapNotNull { diskRate(it, pick) }.takeIf { it.isNotEmpty() }?.sum()

    return Metrics(
      cpuPercent = current.cpuPercent ?: cpuPercent(previous?.cpu, current.cpu),
      corePercents = if (current.corePercents.isNotEmpty()) current.corePercents
      else current.cores.mapIndexed { index, ticks -> cpuPercent(previous?.cores?.getOrNull(index), ticks) },
      load = current.load,
      uptimeSeconds = current.uptimeSeconds,
      memoryTotal = current.memoryTotal,
      memoryUsed = current.memoryUsed,
      swapTotal = current.swapTotal,
      swapUsed = current.swapUsed,
      disks = current.disks.map { disk ->
        DiskUse(disk.mount, disk.usedBytes, disk.totalBytes, diskRate(disk.device) { it.first }, diskRate(disk.device) { it.second })
      },
      diskReadRate = totalDiskRate { it.first },
      diskWriteRate = totalDiskRate { it.second },
      interfaces = current.interfaces.map { (name, now) ->
        val earlier = previous?.interfaces?.get(name)
        InterfaceUse(
          name,
          now.first,
          now.second,
          perSecond(earlier?.first, now.first, seconds),
          perSecond(earlier?.second, now.second, seconds),
        )
      },
      tcpConnections = current.tcpConnections,
      processes = current.processes
        .map { ProcessUse(it.pid, it.name, processPercent(it), it.memoryBytes) }
        .sortedWith(compareByDescending<ProcessUse> { it.cpuPercent ?: -1.0 }.thenByDescending { it.memoryBytes ?: -1L })
        .take(10),
    )
  }
}
