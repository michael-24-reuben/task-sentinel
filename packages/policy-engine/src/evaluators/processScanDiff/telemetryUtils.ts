import {ActiveProcessSnapshot} from "@task-sentinel/shared";

export function getNetworkTotal(telemetry: ActiveProcessSnapshot['telemetry']): number {
    return telemetry.network?.totalBytesPerSecond ?? 0;
}

export function getConnectionCount(telemetry: ActiveProcessSnapshot['telemetry']): number {
    return telemetry.network?.connectionCount ?? 0;
}

