export const DECISION = {
    IGNORE: 'IGNORE',
    MONITOR: 'MONITOR',
    AUTO_KILL: 'AUTO_KILL',
    WHITELIST: 'WHITELIST',
    SNOOZE: 'SNOOZE',
    REQUIRE_CONFIRMATION: 'REQUIRE_CONFIRMATION',
} as const;

export type UserDecision = (typeof DECISION)[keyof typeof DECISION];

export const CONSTRAINT = {
    ALWAYS_ACTIVE: 'ALWAYS_ACTIVE',
    CONTEXTUAL_SAFETY: 'CONTEXTUAL_SAFETY',
    RESOURCE_CAPPING: 'RESOURCE_CAPPING',
    TIME_RESTRICTED: 'TIME_RESTRICTED',
} as const;

export type UserDecisionConstraintType = (typeof CONSTRAINT)[keyof typeof CONSTRAINT];

export const MATCH_TYPE = {
    EXACT: 'EXACT',
    REGEX: 'REGEX',
    GLOB: 'GLOB',
}

export type UserDecisionMatchType = (typeof MATCH_TYPE)[keyof typeof MATCH_TYPE];

export interface UserDecisionResourceLimits {
    cpuPercent?: number;
    memoryMb?: number;
    networkTotalBytesPerSecond?: number;
    diskTotalBytesPerSecond?: number;
    connectionCount?: number;
}

export interface UserDecisionTimeWindow {
    /**
     * Local time in HH:mm format.
     * Example: "09:00"
     */
    startLocalTime: string;

    /**
     * Local time in HH:mm format.
     * Example: "17:30"
     */
    endLocalTime: string;
}

export interface UserDecisionContextRequirement {
    requiredDomain?: string;
    requiredVitality?: string;
    requiredFlags?: string[];
    forbiddenFlags?: string[];
    requireValidSignature?: boolean;
    requireKnownPath?: boolean;
}

export interface UserDecisionTarget {
    executableName?: string;
    executionPath?: string;
    commandLine?: string;
    signaturePublisher?: string;
    metadataPublisher?: string;
    sha256?: string;
    domain?: string;
    vitality?: string;
    activeFlags?: string[];
    events?: string[];
}

export interface UserDecisionRule {
    ruleId: string;

    /**
     * Optional human label.
     */
    name?: string;

    /**
     * Primary process target.
     *
     * For simple rules, use:
     * targetPattern: "^downloader2\\.exe$"
     * targetField: "executableName"
     */
    targetPattern?: string;
    targetField?: keyof UserDecisionTarget;
    matchType?: UserDecisionMatchType;

    /**
     * Optional structured target matching.
     * These are AND-matched.
     */
    target?: UserDecisionTarget;

    decision: UserDecision;
    constraintType: UserDecisionConstraintType;

    enabled?: boolean;

    /**
     * If set and expired, the rule is ignored.
     */
    expirationEpochMs?: number | null;

    resourceLimits?: UserDecisionResourceLimits;
    timeWindow?: UserDecisionTimeWindow;
    context?: UserDecisionContextRequirement;

    userNotes?: string;
}