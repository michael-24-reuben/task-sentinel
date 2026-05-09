import {ResourceTelemetryProvider} from "./ResourceTelemetryProvider.js";

export class ThreadsTelemetryProvider implements ResourceTelemetryProvider {
    getSectionName(): string {
        return 'threads';
    }

    buildScriptSection(): string {
        return `
try {
  $result.threads = [int]$p.Threads.Count
} catch {}
`;
    }
}

