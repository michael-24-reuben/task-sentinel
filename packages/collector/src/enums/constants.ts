import {ProcessCollectionProfile} from "../types.js";

export const PROCESS_COLLECTION_PROFILE_ALIASES = {
    includeParentPid: 'include-parent-pid',
    includeExecutionPath: 'include-execution-path',
    includeCommandLine: 'include-command-line',
    includeUser: 'include-user',
    includeMetadataPublisher: 'include-metadata-publisher',

    includeCpu: 'include-cpu',
    includeMemory: 'include-memory',
    includeDisk: 'include-disk',
    includeNetwork: 'include-network',
    includeGpu: 'include-gpu',
    includeThreads: 'include-threads',
    includeHandles: 'include-handles',

    includeLifecycle: 'include-lifecycle',
    includePriority: 'include-priority',
    includeMemoryDeep: 'include-memory-deep',
    includeDiskDeep: 'include-disk-deep',
    includeNetworkDeep: 'include-network-deep',
    includeWindow: 'include-window',
    includeSecurity: 'include-security',

    needsCim: 'needs-cim',
    needsOwner: 'needs-owner',
    needsDisk: 'needs-disk',
    needsNetwork: 'needs-network',
    needsGpu: 'needs-gpu',
    needsMetadataPublisher: 'needs-metadata-publisher',
} as const satisfies Record<keyof ProcessCollectionProfile, string>;

export type ProcessCollectionProfileField = keyof ProcessCollectionProfile;

export type ProcessCollectionProfileAlias = typeof PROCESS_COLLECTION_PROFILE_ALIASES[ProcessCollectionProfileField];

const PROFILE_FIELD_BY_ALIAS = Object.fromEntries(
    Object.entries(PROCESS_COLLECTION_PROFILE_ALIASES).map(([field, alias]) => [
        alias,
        field,
    ]),
) as Record<ProcessCollectionProfileAlias, ProcessCollectionProfileField>;

export function resolveProfileField(fieldOrAlias: ProcessCollectionProfileField | ProcessCollectionProfileAlias,): ProcessCollectionProfileField {
    return (
        PROFILE_FIELD_BY_ALIAS[fieldOrAlias as ProcessCollectionProfileAlias] ??
        fieldOrAlias
    ) as ProcessCollectionProfileField;
}

export function getProfileValue(profile: ProcessCollectionProfile, fieldOrAlias: ProcessCollectionProfileField | ProcessCollectionProfileAlias,): boolean {
    const field = resolveProfileField(fieldOrAlias);
    return profile[field] ?? false;
}

export function getProfileAlias(field: ProcessCollectionProfileField,): ProcessCollectionProfileAlias {
    return PROCESS_COLLECTION_PROFILE_ALIASES[field];
}

export function setProfileValue(profile: ProcessCollectionProfile, fieldOrAlias: ProcessCollectionProfileField | ProcessCollectionProfileAlias, value: boolean,): ProcessCollectionProfile {
    const field = resolveProfileField(fieldOrAlias);

    return {
        ...profile,
        [field]: value,
    };
}

export function forEachProfileField(
    profile: ProcessCollectionProfile,
    callback: (
        field: ProcessCollectionProfileField,
        alias: ProcessCollectionProfileAlias,
        value: boolean,
    ) => void,
): void {
    for (const field of Object.keys(PROCESS_COLLECTION_PROFILE_ALIASES) as ProcessCollectionProfileField[]) {
        callback(
            field,
            PROCESS_COLLECTION_PROFILE_ALIASES[field],
            profile[field] ?? false,
        );
    }
}

export function profileAliasEntries() {
    return Object.entries(PROCESS_COLLECTION_PROFILE_ALIASES) as Array<
        [
            keyof typeof PROCESS_COLLECTION_PROFILE_ALIASES,
            typeof PROCESS_COLLECTION_PROFILE_ALIASES[keyof typeof PROCESS_COLLECTION_PROFILE_ALIASES],
        ]
    >;
}

export function* profileFieldEntries(profile: ProcessCollectionProfile,): Generator<[
    field: ProcessCollectionProfileField,
    alias: ProcessCollectionProfileAlias,
    value: boolean,
]> {
    for (const field of Object.keys(PROCESS_COLLECTION_PROFILE_ALIASES) as ProcessCollectionProfileField[]) {
        yield [
            field,
            PROCESS_COLLECTION_PROFILE_ALIASES[field],
            profile[field] ?? false,
        ];
    }
}