import {ResourceTelemetryProvider} from "./ResourceTelemetryProvider.js";

export class HandlesTelemetryProvider implements ResourceTelemetryProvider {
    getSectionName(): string {
        return 'handles';
    }

    buildScriptSection(): string {
        return `
try {
  $result.handles = [int]$p.HandleCount
} catch {}
`;
    }
}

