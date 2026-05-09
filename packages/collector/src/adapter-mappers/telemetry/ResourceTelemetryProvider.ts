/**
 * Defines the contract for a resource telemetry provider.
 * Each provider is responsible for building a PowerShell script section
 * that collects a specific telemetry metric.
 */
export interface ResourceTelemetryProvider {
    /**
     * Returns the PowerShell script section for this telemetry metric.
     * The script should populate the `$result` ordered hashtable with the metric data.
     */
    buildScriptSection(): string;

    /**
     * Returns the name of the telemetry section (e.g., 'cpu', 'memory', 'disk').
     * Used for filtering and identification.
     */
    getSectionName(): string;
}

