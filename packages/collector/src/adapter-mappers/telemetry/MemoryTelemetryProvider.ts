import {ResourceTelemetryProvider} from "./ResourceTelemetryProvider.js";

export class MemoryTelemetryProvider implements ResourceTelemetryProvider {
    getSectionName(): string {
        return 'memory';
    }

    buildScriptSection(): string {
        return `
try {
  $result.memoryMb = [double][Math]::Round(($p.WorkingSet64 / 1MB), 2)
} catch {}
`;
    }
}

