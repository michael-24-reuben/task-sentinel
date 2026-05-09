import {ResourceTelemetryProvider} from "./ResourceTelemetryProvider.js";

export class CpuTelemetryProvider implements ResourceTelemetryProvider {
    getSectionName(): string {
        return 'cpu';
    }

    buildScriptSection(): string {
        return `
try {
  $cpuCounter = Get-Counter "\\Process(*)\\ID Process","\\Process(*)\\% Processor Time" -ErrorAction SilentlyContinue
  $instances = @{}

  foreach ($sample in $cpuCounter.CounterSamples) {
    if ($sample.Path -match "\\\\process\\((.+)\\)\\\\id process$") {
      $instances[$matches[1]] = @{
        Id = [int]$sample.CookedValue
        Cpu = 0
      }
    }
  }

  foreach ($sample in $cpuCounter.CounterSamples) {
    if ($sample.Path -match "\\\\process\\((.+)\\)\\\\% processor time$") {
      $name = $matches[1]
      if ($instances.ContainsKey($name)) {
        $instances[$name].Cpu = [double]$sample.CookedValue
      }
    }
  }

  foreach ($entry in $instances.Values) {
    if ($entry.Id -eq $pidTarget) {
      $result.cpuPercent = [double]$entry.Cpu
      break
    }
  }
} catch {}
`;
    }
}

