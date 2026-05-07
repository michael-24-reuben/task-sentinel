import {ProcessIdentitySnapshot, ProcessState} from "@task-sentinel/shared";

export function normalizeProcessState(state: ProcessIdentitySnapshot['state']): ProcessState {
    const normalized = String(state ?? 'UNKNOWN').toUpperCase();
    if (normalized === 'RUNNING' || normalized === 'STOPPED') return normalized;
    return 'UNKNOWN';
}

export function normalizeIdentityPart(value: string | undefined): string {
    return value?.trim().toLowerCase() ?? '';
}

