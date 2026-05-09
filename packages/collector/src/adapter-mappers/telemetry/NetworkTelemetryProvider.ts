import {ResourceTelemetryProvider} from "./ResourceTelemetryProvider.js";

export class NetworkTelemetryProvider implements ResourceTelemetryProvider {
    getSectionName(): string {
        return 'network';
    }

    buildScriptSection(): string {
        return `
try {
  $connectionCount = @(
    Get-NetTCPConnection -OwningProcess $pidTarget -ErrorAction SilentlyContinue
  ).Count

  $result.network = [ordered]@{
    receiveBytesPerSecond = 0
    sendBytesPerSecond = 0
    totalBytesPerSecond = 0
    connectionCount = [int]$connectionCount
  }
} catch {}
`;
    }
}

