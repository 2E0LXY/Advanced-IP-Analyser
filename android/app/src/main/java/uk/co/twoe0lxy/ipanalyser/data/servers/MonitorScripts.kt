package uk.co.twoe0lxy.ipanalyser.data.servers

import java.util.Base64

/** Constant, read-only commands. Nothing is ever interpolated into them. */
object MonitorScripts {
  private val linux = """
    export LC_ALL=C
    echo @@stat; grep '^cpu' /proc/stat
    echo @@loadavg; cat /proc/loadavg
    echo @@uptime; cat /proc/uptime
    echo @@meminfo; cat /proc/meminfo
    echo @@df; df -P -k 2>/dev/null
    echo @@diskstats; cat /proc/diskstats 2>/dev/null
    echo @@netdev; cat /proc/net/dev
    echo @@tcp; [ -r /proc/net/tcp ] && cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk '${'$'}4=="01"{n++} END{print n+0}'
    echo @@pagesize; getconf PAGESIZE 2>/dev/null || grep -m1 KernelPageSize /proc/self/smaps 2>/dev/null
    echo @@ps; cat /proc/[0-9]*/stat 2>/dev/null | awk '{ i=index(${'$'}0,"("); n=split(${'$'}0,a,")"); r=a[n]; split(r,f," "); if (i) print ${'$'}1, f[12]+f[13], f[22], substr(${'$'}0,i+1,length(${'$'}0)-length(r)-i-1) }'
  """.trimIndent() + "\n"

  private val macos = """
    export LC_ALL=C
    PATH="${'$'}PATH:/usr/sbin:/sbin"
    echo @@top; top -l 1 -n 0 2>/dev/null | grep 'CPU usage'
    echo @@loadavg; sysctl -n vm.loadavg
    echo @@boottime; sysctl -n kern.boottime
    echo @@now; date +%s
    echo @@memsize; sysctl -n hw.memsize
    echo @@vmstat; vm_stat
    echo @@swap; sysctl -n vm.swapusage
    echo @@df; df -P -k 2>/dev/null
    echo @@netstat; netstat -ibn 2>/dev/null
    echo @@tcp; netstat -an -p tcp 2>/dev/null | awk '/ESTABLISHED/{n++} END{print n+0}'
    echo @@ps; ps -A -r -o pid=,pcpu=,rss=,comm= 2>/dev/null | head -n 10
  """.trimIndent() + "\n"

  private val freebsd = """
    export LC_ALL=C
    PATH="${'$'}PATH:/usr/sbin:/sbin"
    echo @@cptime; sysctl -n kern.cp_time
    echo @@cptimes; sysctl -n kern.cp_times
    echo @@loadavg; sysctl -n vm.loadavg
    echo @@boottime; sysctl -n kern.boottime
    echo @@now; date +%s
    echo @@memsize; sysctl -n hw.physmem
    echo @@pagesize; sysctl -n hw.pagesize
    echo @@freepages; sysctl -n vm.stats.vm.v_free_count
    echo @@inactivepages; sysctl -n vm.stats.vm.v_inactive_count
    echo @@swap; swapinfo -k 2>/dev/null
    echo @@df; df -P -k 2>/dev/null
    echo @@netstat; netstat -ibn 2>/dev/null
    echo @@tcp; netstat -an -p tcp 2>/dev/null | awk '/ESTABLISHED/{n++} END{print n+0}'
    echo @@ps; ps -axc -r -o pid=,pcpu=,rss=,comm= 2>/dev/null | head -n 10
  """.trimIndent() + "\n"

  val windowsSource = """
    ${'$'}ErrorActionPreference = 'SilentlyContinue'
    ${'$'}ProgressPreference = 'SilentlyContinue'
    function Row { ${'$'}args -join "`t" }
    '@@cpu'; Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor | ForEach-Object { Row ${'$'}_.Name ${'$'}_.PercentProcessorTime }
    ${'$'}os = Get-CimInstance Win32_OperatingSystem
    '@@memory'; Row ${'$'}os.TotalVisibleMemorySize ${'$'}os.FreePhysicalMemory
    '@@uptime'; [long]((Get-Date) - ${'$'}os.LastBootUpTime).TotalSeconds
    '@@swap'; Get-CimInstance Win32_PageFileUsage | ForEach-Object { Row ${'$'}_.AllocatedBaseSize ${'$'}_.CurrentUsage }
    '@@disks'; Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { Row ${'$'}_.DeviceID ${'$'}_.Size ${'$'}_.FreeSpace }
    '@@diskio'; Get-CimInstance Win32_PerfRawData_PerfDisk_LogicalDisk | Where-Object { ${'$'}_.Name -like '?:' } | ForEach-Object { Row ${'$'}_.Name ${'$'}_.DiskReadBytesPersec ${'$'}_.DiskWriteBytesPersec }
    '@@net'; Get-NetAdapterStatistics | ForEach-Object { Row ${'$'}_.Name ${'$'}_.ReceivedBytes ${'$'}_.SentBytes }
    '@@tcp'; @(Get-NetTCPConnection -State Established).Count
    '@@ps'; Get-Process | Where-Object { ${'$'}_.Id -ne 0 } | ForEach-Object { Row ${'$'}_.Id ${'$'}_.CPU ${'$'}_.WorkingSet64 ${'$'}_.ProcessName }
  """.trimIndent()

  private val windowsCommand: String by lazy { powershell(windowsSource) }

  private fun powershell(script: String) = "powershell -NoProfile -NonInteractive -EncodedCommand " +
    Base64.getEncoder().encodeToString(script.toByteArray(Charsets.UTF_16LE))

  suspend fun detect(connection: SshConnection): RemoteOs {
    val uname = connection.exec("uname -s", timeoutMillis = 10_000).output.trim()
    osFromUname(uname)?.let { return it }
    val windows = connection.exec(powershell("[Environment]::OSVersion.Platform"), timeoutMillis = 20_000)
    if ("Win32NT" in windows.output) return RemoteOs.WINDOWS
    throw SshFailure("This operating system is not recognised, so it cannot be monitored.")
  }

  fun osFromUname(uname: String): RemoteOs? = when {
    uname == "Linux" -> RemoteOs.LINUX
    uname == "Darwin" -> RemoteOs.MACOS
    uname == "FreeBSD" -> RemoteOs.FREEBSD
    listOf("MINGW", "MSYS", "CYGWIN", "Windows").any { uname.startsWith(it) } -> RemoteOs.WINDOWS
    else -> null
  }

  suspend fun sample(connection: SshConnection, os: RemoteOs): RawSample {
    val result = when (os) {
      RemoteOs.LINUX -> connection.exec("sh -s", linux, 15_000, SAMPLE_LIMIT)
      RemoteOs.MACOS -> connection.exec("sh -s", macos, 20_000, SAMPLE_LIMIT)
      RemoteOs.FREEBSD -> connection.exec("sh -s", freebsd, 20_000, SAMPLE_LIMIT)
      RemoteOs.WINDOWS -> connection.exec(windowsCommand, timeoutMillis = 40_000, limit = SAMPLE_LIMIT)
    }
    if (result.timedOut) throw SshFailure("The server took too long to report its state.")
    if ("@@" !in result.output) throw SshFailure("The server returned no monitoring data.")
    return Parsers.parse(os, result.output)
  }

  private const val SAMPLE_LIMIT = 1024 * 1024
}
