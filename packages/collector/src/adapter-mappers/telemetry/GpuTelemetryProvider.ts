import {ResourceTelemetryProvider} from "./ResourceTelemetryProvider.js";

export class GpuTelemetryProvider implements ResourceTelemetryProvider {
    getSectionName(): string {
        return 'gpu';
    }

    buildScriptSection(): string {
        return `
try {
  $gpuUsage = $null
  $gpuEngine = $null

  $gpuCounters = Get-Counter "\\GPU Engine(*)\\Utilization Percentage" -ErrorAction SilentlyContinue

  $matchingGpu = @(
    $gpuCounters.CounterSamples | Where-Object {
      $_.InstanceName -match "pid_$pidTarget"
    }
  )

  if ($matchingGpu.Count -gt 0) {
    $gpuUsage = [double](($matchingGpu | Measure-Object CookedValue -Sum).Sum)
    $gpuEngine = ($matchingGpu | Sort-Object CookedValue -Descending | Select-Object -First 1).InstanceName
  }

  $result.gpu = [ordered]@{
    usagePercent = $gpuUsage
    dedicatedMemoryMb = $null
    sharedMemoryMb = $null
    engine = $gpuEngine
  }
} catch {}
`;
    }
}

