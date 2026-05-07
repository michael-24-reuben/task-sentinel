import {
    VITALITY,
    isCoreOsProcess,
    isSystemSupportProcess,
    type Vitality,
} from '@task-sentinel/shared';

type ProcessNameInput = {
    identity: {
        executableName: string;
    };
};

export function inferVitality(process: ProcessNameInput): Vitality {
    const { executableName } = process.identity;

    if (isCoreOsProcess(executableName)) return VITALITY.CORE_OS;
    if (isSystemSupportProcess(executableName)) return VITALITY.SYSTEM_SUPPORT;

    return VITALITY.USER_LAND;
}

export function inferVitalityFromName(executableName: string): Vitality {
    if (isCoreOsProcess(executableName)) return VITALITY.CORE_OS;
    if (isSystemSupportProcess(executableName)) return VITALITY.SYSTEM_SUPPORT;

    return VITALITY.USER_LAND;
}