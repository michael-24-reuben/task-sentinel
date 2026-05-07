import type {
    PolicyAction,
} from '../constants/enums.js';
import {ActiveProcessSnapshot} from "./snapshot.js";

export interface PolicyEvaluation {
    process: ActiveProcessSnapshot;
    action: PolicyAction;
    reasons: string[];
    matchedRuleIds: string[];
    safeToAutoAct: boolean;
}
