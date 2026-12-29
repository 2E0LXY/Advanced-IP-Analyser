package uk.co.twoe0lxy.ipanalyser.data.servers

/** Pure parsers for the output of [MonitorScripts]. Sections begin with `@@name`. */
object Parsers {
  private val spaces = Regex("\\s+")

  fun sections(output: String): Map<String, List<String>> {
    val result = mutableMapOf<String, MutableList<String>>()
    var current: MutableList<String>? = null
    output.lineSequence().forEach { raw ->
      val line = raw.trimEnd('\r')
      if (line.startsWith("@@")) current = result.getOrPut(line.drop(2).trim()) { mutableListOf() }
      else if (line.isNotBlank()) current?.add(line)
    }
    return result
  }

  fun parse(os: RemoteOs, output: String): RawSample {
    val sections = sections(output)
    return when (os) {
      RemoteOs.LINUX -> linux(sections)
      RemoteOs.MACOS -> macos(sections)
      RemoteOs.FREEBSD -> freebsd(sections)
      RemoteOs.WINDOWS -> windows(sections)
    }
  }

  private fun words(line: String) = line.trim().split(spaces)

  private fun Map<String, List<String>>.first(name: String) = this[name]?.firstOrNull()?.trim()

  fun linux(s: Map<String, List<String>>): RawSample {
    var total: CpuTicks? = null
    val cores = mutableListOf<CpuTicks>()
    s["stat"].orEmpty().forEach { line ->
      if (!line.startsWith("cpu")) return@forEach
      val parts = words(line)
      // user nice system idle iowait irq softirq steal; guest time is already inside user.
      val values = parts.drop(1).take(8).map { it.toLongOrNull() ?: return@forEach }
      if (values.size < 4) return@forEach
      val sum = values.sum()
      val ticks = CpuTicks(sum - values[3] - values.getOrElse(4) { 0L }, sum)
      if (parts[0] == "cpu") total = ticks else cores += ticks
    }

    val memory = s["meminfo"].orEmpty().mapNotNull { line ->
      val parts = words(line)
      val value = parts.getOrNull(1)?.toLongOrNull() ?: return@mapNotNull null
      parts[0].removeSuffix(":") to value * 1024
    }.toMap()
    val memoryTotal = memory["MemTotal"]
    val available = memory["MemAvailable"] ?: memory["MemFree"]?.let { free ->
      val buffers = memory["Buffers"]
      val cached = memory["Cached"]
      if (buffers == null || cached == null) null else free + buffers + cached
    }
    val swapTotal = memory["SwapTotal"]
    val swapFree = memory["SwapFree"]

    val diskCounters = mutableMapOf<String, Counters>()
    s["diskstats"].orEmpty().forEach { line ->
      val parts = words(line)
      val read = parts.getOrNull(5)?.toLongOrNull() ?: return@forEach
      val written = parts.getOrNull(9)?.toLongOrNull() ?: return@forEach
      diskCounters[parts[2]] = Counters(read * 512, written * 512)
    }
    val wholeDisk = Regex("^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|hd[a-z]+|nvme\\d+n\\d+|mmcblk\\d+)$")

    val interfaces = linkedMapOf<String, Counters>()
    s["netdev"].orEmpty().forEach { line ->
      val colon = line.indexOf(':')
      if (colon < 0) return@forEach
      val name = line.substring(0, colon).trim()
      val values = words(line.substring(colon + 1))
      val received = values.getOrNull(0)?.toLongOrNull() ?: return@forEach
      val sent = values.getOrNull(8)?.toLongOrNull() ?: return@forEach
      if (name != "lo") interfaces[name] = Counters(received, sent)
    }

    val pageSize = s.first("pagesize")?.let { words(it) }?.let { parts ->
      // Either `getconf PAGESIZE` (bytes) or the `KernelPageSize: 4 kB` line from smaps.
      if (parts.size >= 3 && parts[2] == "kB") parts[1].toLongOrNull()?.times(1024) else parts[0].toLongOrNull()
    }
    val processes = s["ps"].orEmpty().mapNotNull { line ->
      val parts = line.trim().split(spaces, limit = 4)
      if (parts.size < 4) return@mapNotNull null
      val pid = parts[0].toLongOrNull() ?: return@mapNotNull null
      val ticks = parts[1].toDoubleOrNull() ?: return@mapNotNull null
      val pages = parts[2].toLongOrNull()
      RawProcess(pid, parts[3], if (pages == null || pageSize == null) null else pages * pageSize, cpuTime = ticks)
    }

    return RawSample(
      cpu = total,
      cores = cores,
      load = loadValues(s.first("loadavg")),
      uptimeSeconds = s.first("uptime")?.let { words(it)[0].toDoubleOrNull()?.toLong() },
      memoryTotal = memoryTotal,
      memoryUsed = if (memoryTotal == null || available == null) null else (memoryTotal - available).coerceAtLeast(0),
      swapTotal = swapTotal,
      swapUsed = if (swapTotal == null || swapFree == null) null else (swapTotal - swapFree).coerceAtLeast(0),
      disks = disks(s["df"].orEmpty()),
      diskCounters = diskCounters,
      wholeDisks = diskCounters.keys.filter { wholeDisk.matches(it) }.toSet(),
      interfaces = interfaces,
      tcpConnections = s.first("tcp")?.toIntOrNull(),
      processes = processes,
    )
  }

  private fun loadValues(line: String?): List<Double>? {
    if (line == null) return null
    val values = words(line.replace("{", " ").replace("}", " ")).take(3).mapNotNull { it.toDoubleOrNull() }
    return values.takeIf { it.size == 3 }
  }

  /** `df -P -k` output. Memory-backed and loop file systems are left out. */
  fun disks(lines: List<String>): List<RawDisk> = lines.mapNotNull { line ->
    val parts = words(line)
    if (parts.size < 6) return@mapNotNull null
    // A file system name may contain spaces (macOS "map auto_home"), so find the capacity column.
    val capacity = parts.indices.firstOrNull { it >= 4 && parts[it].endsWith("%") } ?: return@mapNotNull null
    val total = parts[capacity - 3].toLongOrNull() ?: return@mapNotNull null
    val used = parts[capacity - 2].toLongOrNull() ?: return@mapNotNull null
    val source = parts.subList(0, capacity - 3).joinToString(" ")
    val mount = parts.subList(capacity + 1, parts.size).joinToString(" ")
    val pseudo = source in setOf("tmpfs", "devtmpfs", "devfs", "udev", "none", "shm", "map auto_home") ||
      source.startsWith("/dev/loop") || source.startsWith("map ") || (source == "overlay" && mount != "/")
    if (total <= 0 || mount.isEmpty() || pseudo) null
    else RawDisk(mount, source.substringAfterLast('/'), used * 1024, total * 1024)
  }.distinctBy { it.mount }

  /** `netstat -ibn` on macOS and FreeBSD: the link-level row of each interface carries the totals. */
  fun netstatInterfaces(lines: List<String>): Map<String, Counters> {
    val header = lines.firstOrNull { it.startsWith("Name") } ?: return emptyMap()
    val columns = words(header)
    val received = columns.indexOf("Ibytes")
    val sent = columns.indexOf("Obytes")
    if (received < 0 || sent < 0) return emptyMap()
    val result = linkedMapOf<String, Counters>()
    lines.forEach { line ->
      if ("<Link#" !in line) return@forEach
      val parts = words(line)
      val name = parts[0].removeSuffix("*")
      // Interfaces without a hardware address have one column fewer, so count from the right.
      val first = parts.getOrNull(parts.size - (columns.size - received))?.toLongOrNull() ?: return@forEach
      val second = parts.getOrNull(parts.size - (columns.size - sent))?.toLongOrNull() ?: return@forEach
      if (!name.startsWith("lo")) result[name] = Counters(first, second)
    }
    return result
  }

  private fun bsdProcesses(lines: List<String>): List<RawProcess> = lines.mapNotNull { line ->
    val parts = line.trim().split(spaces, limit = 4)
    if (parts.size < 4) return@mapNotNull null
    val pid = parts[0].toLongOrNull() ?: return@mapNotNull null
    RawProcess(
      pid,
      parts[3].substringAfterLast('/'),
      parts[2].toLongOrNull()?.times(1024),
      cpuPercent = parts[1].replace(',', '.').toDoubleOrNull(),
    )
  }

  /** `{ sec = 1700000000, usec = 0 } ...` from `sysctl -n kern.boottime`. */
  private fun uptime(s: Map<String, List<String>>): Long? {
    val boot = s.first("boottime")?.let { Regex("sec\\s*=\\s*(\\d+)").find(it)?.groupValues?.get(1)?.toLongOrNull() }
    val now = s.first("now")?.toLongOrNull()
    return if (boot == null || now == null || now < boot) null else now - boot
  }

  fun macos(s: Map<String, List<String>>): RawSample {
    val idle = s["top"].orEmpty().firstOrNull { it.startsWith("CPU usage") }
      ?.let { Regex("([\\d.]+)%\\s+idle").find(it)?.groupValues?.get(1)?.toDoubleOrNull() }
    val vm = s["vmstat"].orEmpty()
    val pageSize = vm.firstOrNull()?.let { Regex("page size of (\\d+)").find(it)?.groupValues?.get(1)?.toLongOrNull() }
    fun pages(label: String) = vm.firstOrNull { it.startsWith(label) }
      ?.substringAfter(':')?.trim()?.removeSuffix(".")?.toLongOrNull()
    val memoryTotal = s.first("memsize")?.toLongOrNull()
    // The same definition as Activity Monitor's "used": app, wired and compressed memory.
    val used = listOf("Anonymous pages", "Pages wired down", "Pages occupied by compressor").map(::pages)
    val purgeable = pages("Pages purgeable") ?: 0L
    val memoryUsed = if (pageSize == null || used.any { it == null }) null
    else ((used.sumOf { it!! } - purgeable) * pageSize).coerceAtLeast(0)
    val swap = s.first("swap")
    fun swapValue(label: String): Long? = swap?.let { line ->
      Regex("$label\\s*=\\s*([\\d.]+)([KMG])").find(line)?.destructured?.let { (number, unit) ->
        val scale = when (unit) { "K" -> 1024.0; "M" -> 1024.0 * 1024; else -> 1024.0 * 1024 * 1024 }
        number.toDoubleOrNull()?.times(scale)?.toLong()
      }
    }
    return RawSample(
      cpuPercent = idle?.let { (100 - it).coerceIn(0.0, 100.0) },
      load = loadValues(s.first("loadavg")),
      uptimeSeconds = uptime(s),
      memoryTotal = memoryTotal,
      memoryUsed = memoryUsed,
      swapTotal = swapValue("total"),
      swapUsed = swapValue("used"),
      disks = disks(s["df"].orEmpty()),
      interfaces = netstatInterfaces(s["netstat"].orEmpty()),
      tcpConnections = s.first("tcp")?.toIntOrNull(),
      processes = bsdProcesses(s["ps"].orEmpty()),
    )
  }

  fun freebsd(s: Map<String, List<String>>): RawSample {
    /** user nice system interrupt idle */
    fun ticks(values: List<Long>) = CpuTicks(values.sum() - values[4], values.sum())
    val total = s.first("cptime")?.let { words(it).mapNotNull(String::toLongOrNull) }?.takeIf { it.size == 5 }?.let(::ticks)
    val cores = s.first("cptimes")?.let { words(it).mapNotNull(String::toLongOrNull) }
      ?.chunked(5)?.filter { it.size == 5 }?.map(::ticks).orEmpty()
    val pageSize = s.first("pagesize")?.toLongOrNull()
    val memoryTotal = s.first("memsize")?.toLongOrNull()
    val free = s.first("freepages")?.toLongOrNull()
    val inactive = s.first("inactivepages")?.toLongOrNull()
    val swap = s["swap"].orEmpty().map(::words).filter { it.size >= 3 && it[0].startsWith("/") }
    return RawSample(
      cpu = total,
      cores = cores,
      load = loadValues(s.first("loadavg")),
      uptimeSeconds = uptime(s),
      memoryTotal = memoryTotal,
      memoryUsed = if (memoryTotal == null || pageSize == null || free == null || inactive == null) null
      else (memoryTotal - (free + inactive) * pageSize).coerceAtLeast(0),
      swapTotal = swap.takeIf { it.isNotEmpty() }?.sumOf { (it[1].toLongOrNull() ?: 0L) * 1024 },
      swapUsed = swap.takeIf { it.isNotEmpty() }?.sumOf { (it[2].toLongOrNull() ?: 0L) * 1024 },
      disks = disks(s["df"].orEmpty()),
      interfaces = netstatInterfaces(s["netstat"].orEmpty()),
      tcpConnections = s.first("tcp")?.toIntOrNull(),
      processes = bsdProcesses(s["ps"].orEmpty()),
    )
  }

  /** Tab-separated rows written by the PowerShell script. */
  fun windows(s: Map<String, List<String>>): RawSample {
    fun rows(name: String) = s[name].orEmpty().map { it.split('\t') }
    fun number(value: String?) = value?.trim()?.replace(',', '.')?.toDoubleOrNull()
    fun whole(value: String?) = value?.trim()?.toLongOrNull()

    val processors = rows("cpu").mapNotNull { row -> number(row.getOrNull(1))?.let { row[0] to it } }
    val cores = processors.filter { it.first.toIntOrNull() != null }.sortedBy { it.first.toInt() }.map { it.second }
    val memory = rows("memory").firstOrNull()
    val memoryTotal = whole(memory?.getOrNull(0))?.times(1024)
    val memoryFree = whole(memory?.getOrNull(1))?.times(1024)
    val swap = rows("swap").mapNotNull { row ->
      val total = whole(row.getOrNull(0)) ?: return@mapNotNull null
      val used = whole(row.getOrNull(1)) ?: return@mapNotNull null
      total * 1024 * 1024 to used * 1024 * 1024
    }
    val disks = rows("disks").mapNotNull { row ->
      val total = whole(row.getOrNull(1)) ?: return@mapNotNull null
      val free = whole(row.getOrNull(2)) ?: return@mapNotNull null
      RawDisk(row[0], row[0], total - free, total)
    }
    val diskCounters = rows("diskio").mapNotNull { row ->
      val read = whole(row.getOrNull(1)) ?: return@mapNotNull null
      val written = whole(row.getOrNull(2)) ?: return@mapNotNull null
      row[0] to Counters(read, written)
    }.toMap()
    return RawSample(
      cpuPercent = processors.firstOrNull { it.first == "_Total" }?.second,
      corePercents = cores,
      uptimeSeconds = whole(s.first("uptime")),
      memoryTotal = memoryTotal,
      memoryUsed = if (memoryTotal == null || memoryFree == null) null else memoryTotal - memoryFree,
      swapTotal = swap.takeIf { it.isNotEmpty() }?.sumOf { it.first },
      swapUsed = swap.takeIf { it.isNotEmpty() }?.sumOf { it.second },
      disks = disks,
      diskCounters = diskCounters,
      wholeDisks = diskCounters.keys,
      interfaces = rows("net").mapNotNull { row ->
        val received = whole(row.getOrNull(1)) ?: return@mapNotNull null
        val sent = whole(row.getOrNull(2)) ?: return@mapNotNull null
        row[0] to Counters(received, sent)
      }.toMap(),
      tcpConnections = s.first("tcp")?.toIntOrNull(),
      processes = rows("ps").mapNotNull { row ->
        val pid = whole(row.getOrNull(0)) ?: return@mapNotNull null
        val name = row.getOrNull(3) ?: return@mapNotNull null
        RawProcess(pid, name, whole(row.getOrNull(2)), cpuTime = number(row.getOrNull(1)))
      },
    )
  }
}
