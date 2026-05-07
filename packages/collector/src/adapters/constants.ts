import type {ProcessCollectionProfile, ScriptSection} from "../types.js";
import {ProcessCollectionProfileAlias, profileAliasEntries} from "../enums/constants.js";

/**
 * Converts CLI/profile aliases into a boolean `ProcessCollectionProfile`.
 *
 * This is the final shape passed to the Windows adapter/script argument builder.
 * Use `'include-all'` only for full audit/debug paths because it enables every
 * supported include/need flag.
 */
export function approveProcessCollectionFields(
    fields: ProcessCollectionProfileAlias[] | 'include-all',
    approvedProfile: ProcessCollectionProfile = {},
): ProcessCollectionProfile {
    if (fields === 'include-all') {
        for (const [field] of profileAliasEntries()) {
            approvedProfile[field] = true;
        }

        return approvedProfile;
    }

    for (const [field, alias] of profileAliasEntries()) {
        if (fields.includes(alias)) {
            approvedProfile[field] = true;
        }
    }

    return approvedProfile;
}

/**
 * Cheap identity + core telemetry profile for normal observer scans.
 *
 * This should align with `STANDARD_SCAN`, not `FAST_SCAN`: it includes enough
 * process context to classify rows, while avoiding heavier security/deep fields.
 */
export const FAST_PROFILE: ProcessCollectionProfile =
    approveProcessCollectionFields([
        'include-cpu',
        'include-memory',
        'include-threads',
        'include-handles',
    ]);

/**
 * Default observer profile for normal process classification.
 *
 * Includes identity, command context, and cheap live counters. Avoids heavier
 * trust, owner, network, disk, and deep inspection fields unless requested.
 */
export const STANDARD_PROFILE: ProcessCollectionProfile =
    approveProcessCollectionFields([
        // Identity / process context
        'include-parent-pid',
        'include-execution-path',
        'include-command-line',

        // Core live metrics
        'include-cpu',
        'include-memory',
        'include-threads',
        'include-handles',

        // Activity signals
        'include-disk',
        'include-network',

        // UI/process context
        'include-lifecycle',
        'include-window',

        // Required script dependencies
        'needs-cim',
        'needs-disk',
        'needs-network',
    ]);

/**
 * Security-oriented profile for unknown, suspicious, or policy-relevant rows.
 *
 * Adds ownership, trust/security signals, network/disk activity, and visible
 * window context. Use at a lower frequency than the standard profile.
 */
export const SURVEILLANCE_PROFILE: ProcessCollectionProfile =
    approveProcessCollectionFields([
        // Identity / ownership
        'include-parent-pid',
        'include-execution-path',
        'include-command-line',
        'include-user',

        // Trust/security context
        'include-metadata-publisher',
        'include-security',

        // Core behavior
        'include-cpu',
        'include-memory',
        'include-disk',
        'include-network',
        'include-threads',
        'include-handles',

        // User-visible context
        'include-window',

        // Required script dependencies
        'needs-cim',
        'needs-owner',
        'needs-disk',
        'needs-network',
        'needs-metadata-publisher',
    ]);

/**
 * Enables every collection field supported by the script adapter.
 *
 * Intended for full audits, manual debugging, or suspicious-process escalation.
 * Do not use for high-frequency polling.
 */
export const FULL_PROFILE: ProcessCollectionProfile = approveProcessCollectionFields("include-all");

/**
 * Predicate used by script builders to decide whether a script section should run.
 *
 * This keeps scan presets separate from the PowerShell implementation details.
 */
export type ScriptApproval = (section: ScriptSection) => boolean;

/**
 * High-frequency polling.
 *
 * Keep this cheap: only fields needed for live table refresh,
 * spike detection, and basic resource heuristics.
 */
export const FAST_SCAN: ScriptSection[] = [
    'cpu',
    'memory',
    'threads',
    'handles',
];

/**
 * Balanced observer scan.
 *
 * Includes enough identity, telemetry, and user-facing context
 * for normal classification without entering full audit territory.
 */
export const STANDARD_SCAN: ScriptSection[] = [
    // Identity / process context
    'parent-pid',
    'execution-path',
    'command-line',
    'cim',

    // Core live metrics
    'cpu',
    'memory',
    'threads',
    'handles',

    // Activity signals
    'disk',
    'network',

    // UI/process context
    'lifecycle',
    'window',
];

/**
 * Security/context-heavy scan.
 *
 * Use for unknown processes, suspicious paths, policy checks,
 * or scheduled surveillance passes.
 */
export const SURVEILLANCE_SCAN: ScriptSection[] = [
    // Identity / ownership
    'parent-pid',
    'execution-path',
    'command-line',
    'user',
    'cim',
    'owner',

    // Trust/security context
    'metadata-publisher',
    'security',

    // Core behavior
    'cpu',
    'memory',
    'disk',
    'network',
    'threads',
    'handles',

    // User-visible context
    'window',
];

/**
 * Deep inspection. Use manually, on suspicious process, or slower interval.
 */
export const FULL_AUDIT: ScriptSection[] = [
    'parent-pid',
    'execution-path',
    'command-line',
    'user',
    'cim',
    'owner',
    'metadata-publisher',
    'cpu',
    'memory',
    'disk',
    'network',
    'gpu',
    'threads',
    'handles',
    'lifecycle',
    'priority',
    'memory-deep',
    'disk-deep',
    'network-deep',
    'window',
    'security'
];

/**
 * User-facing scan groups accepted by `--scan-level`.
 *
 * These are convenience buckets such as `identity`, `telemetry`, or `trust`.
 * They intentionally group multiple low-level `ScriptSection` values so CLI
 * users do not need to know the internal section names.
 */
export type ScanLevelField =
    | 'identity'
    | 'telemetry'
    | 'resources'
    | 'trust'
    | 'deep'
    | 'network'
    | 'disk'
    | 'gpu'
    | 'window'
    | 'security'
    | 'all';

/**
 * Expands user-facing scan groups into script sections.
 *
 * Example: `trust` expands into the sections needed to collect trust-relevant
 * data, while `network` expands into regular and deep network sections.
 *
 * Related to `SCRIPT_SECTION_TO_PROFILE_ALIAS`, but not redundant:
 * - this map answers: "What script sections does this scan-level field mean?"
 * - `SCRIPT_SECTION_TO_PROFILE_ALIAS` answers: "Which profile flags are needed
 *   to make a given script section collect correctly?"
 *
 * Flow:
 * `--scan-level=trust,network`
 *   -> `SCAN_FIELD_TO_SCRIPT_SECTIONS`
 *   -> `ScriptSection[]`
 *   -> `SCRIPT_SECTION_TO_PROFILE_ALIAS`
 *   -> `ProcessCollectionProfileAlias[]`
 *   -> `ProcessCollectionProfile`
 */
export const SCAN_FIELD_TO_SCRIPT_SECTIONS = {
    identity: [
        'parent-pid',
        'execution-path',
        'command-line',
        'user',
        'cim',
        'owner',
    ],

    telemetry: [
        'cpu',
        'memory',
        'threads',
        'handles',
    ],

    resources: [
        'cpu',
        'memory',
        'disk',
        'network',
        'gpu',
        'threads',
        'handles',
    ],

    trust: [
        'execution-path',
        'metadata-publisher',
        'security',
        'cim',
    ],

    deep: [
        'lifecycle',
        'priority',
        'memory-deep',
        'disk-deep',
        'network-deep',
    ],

    network: [
        'network',
        'network-deep',
    ],

    disk: [
        'disk',
        'disk-deep',
    ],

    gpu: [
        'gpu',
    ],

    window: [
        'window',
    ],

    security: [
        'execution-path',
        'metadata-publisher',
        'security',
        'cim',
    ],

    all: FULL_AUDIT,
} as const satisfies Record<ScanLevelField, readonly ScriptSection[]>;

/**
 * Accepted raw scan input.
 *
 * An input may be either a user-facing scan group (`identity`, `trust`, `all`)
 * or a direct low-level script section (`cpu`, `network-deep`, `security`).
 */
export type ScanInputField = ScanLevelField | ScriptSection;

/**
 * Converts low-level script sections into collection profile aliases.
 *
 * This is the bridge between scan intent and script arguments. Some sections map
 * to one include flag, while others require dependency flags too. For example,
 * `user` needs both `include-user` and the owner/CIM dependencies.
 *
 * This pairs with `SCAN_FIELD_TO_SCRIPT_SECTIONS`:
 * - `SCAN_FIELD_TO_SCRIPT_SECTIONS` groups requested scan fields into sections.
 * - `SCRIPT_SECTION_TO_PROFILE_ALIAS` turns those sections into the exact
 *   `ProcessCollectionProfile` aliases needed by the adapter.
 */
export const SCRIPT_SECTION_TO_PROFILE_ALIAS = {
    'parent-pid': 'include-parent-pid',
    'execution-path': 'include-execution-path',
    'command-line': 'include-command-line',
    user: [
        'include-user',
        'needs-owner',
        'needs-cim',
    ],

    cim: 'needs-cim',
    owner: 'needs-owner',

    'metadata-publisher': [
        'include-metadata-publisher',
        'needs-metadata-publisher',
        'needs-cim',
    ],

    cpu: 'include-cpu',
    memory: 'include-memory',
    disk: [
        'include-disk',
        'needs-disk',
    ],
    network: [
        'include-network',
        'needs-network',
    ],
    gpu: [
        'include-gpu',
        'needs-gpu',
    ],
    threads: 'include-threads',
    handles: 'include-handles',

    lifecycle: [
        'include-lifecycle',
        'needs-cim',
    ],
    priority: [
        'include-priority',
        'needs-cim',
    ],
    'memory-deep': 'include-memory-deep',
    'disk-deep': [
        'include-disk-deep',
        'needs-disk',
    ],
    'network-deep': [
        'include-network-deep',
        'needs-network',
    ],
    window: 'include-window',
    security: 'include-security',
} as const satisfies Record<
    ScriptSection,
    ProcessCollectionProfileAlias | readonly ProcessCollectionProfileAlias[]
>;

/**
 * Converts script sections into unique profile aliases.
 *
 * Use this after `resolveScanSections()` when building a
 * `ProcessCollectionProfile` from custom `--scan-level=*` input.
 */
export function aliasesForScriptSections(sections: readonly ScriptSection[],): ProcessCollectionProfileAlias[] {
    return [
        ...new Set(
            sections.flatMap((section) => {
                const aliases = SCRIPT_SECTION_TO_PROFILE_ALIAS[section];

                return Array.isArray(aliases) ? aliases : [aliases];
            }),
        ),
    ];
}

const SCAN_LEVEL_FIELDS = Object.keys(SCAN_FIELD_TO_SCRIPT_SECTIONS,) as ScanLevelField[];

function isScanLevelField(value: string): value is ScanLevelField {
    return SCAN_LEVEL_FIELDS.includes(value as ScanLevelField);
}

function isScriptSection(value: string): value is ScriptSection {
    return FULL_AUDIT.includes(value as ScriptSection);
}

/**
 * Resolves raw `--scan-level` input into unique script sections.
 *
 * Supports both grouped fields like `identity` and direct sections like `cpu`.
 * Unknown values are ignored so callers can decide whether to fallback, warn,
 * or reject the input.
 */
export function resolveScanSections(inputFields: readonly string[]): ScriptSection[] {
    return [
        ...new Set(
            inputFields.flatMap((field) => {
                if (isScanLevelField(field)) {
                    return SCAN_FIELD_TO_SCRIPT_SECTIONS[field];
                }

                if (isScriptSection(field)) {
                    return [field];
                }

                return [];
            }),
        ),
    ];
}