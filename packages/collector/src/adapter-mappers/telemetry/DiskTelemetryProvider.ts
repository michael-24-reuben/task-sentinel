import {ResourceTelemetryProvider} from "./ResourceTelemetryProvider.js";

export class DiskTelemetryProvider implements ResourceTelemetryProvider {
    getSectionName(): string {
        return 'disk';
    }

    buildScriptSection(): string {
        return `
try {
  $diskRead = 0
  $diskWrite = 0

  $diskCounter = Get-Counter "\\Process(*)\\ID Process","\\Process(*)\\IO Read Bytes/sec","\\Process(*)\\IO Write Bytes/sec" -ErrorAction SilentlyContinue
  $instances = @{}

  foreach ($sample in $diskCounter.CounterSamples) {
    if ($sample.Path -match "\\\\process\\((.+)\\)\\\\id process$") {
      $instances[$matches[1]] = @{
        Id = [int]$sample.CookedValue
        Read = 0
        Write = 0
      }
    }
  }

  foreach ($sample in $diskCounter.CounterSamples) {
    if ($sample.Path -match "\\\\process\\((.+)\\)\\\\io read bytes/sec$") {
      $name = $matches[1]
      if ($instances.ContainsKey($name)) {
        $instances[$name].Read = [double]$sample.CookedValue
      }
    }

    if ($sample.Path -match "\\\\process\\((.+)\\)\\\\io write bytes/sec$") {
      $name = $matches[1]
      if ($instances.ContainsKey($name)) {
        $instances[$name].Write = [double]$sample.CookedValue
      }
    }
  }

  foreach ($entry in $instances.Values) {
    if ($entry.Id -eq $pidTarget) {
      $diskRead = [double]$entry.Read
      $diskWrite = [double]$entry.Write
      break
    }
  }

  $result.disk = [ordered]@{
    readBytesPerSecond = [double]$diskRead
    writeBytesPerSecond = [double]$diskWrite
    totalBytesPerSecond = [double]($diskRead + $diskWrite)
  }
} catch {}
`;
    }
}

