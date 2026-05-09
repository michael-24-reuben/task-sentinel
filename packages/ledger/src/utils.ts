import {FullPolicyEvaluation, PolicyEvaluationResult, StandardPolicyEvaluation, SurveillancePolicyEvaluation} from "@task-sentinel/policy-engine";

export function isStandardOrHigher(evaluation: PolicyEvaluationResult,): evaluation is StandardPolicyEvaluation | SurveillancePolicyEvaluation | FullPolicyEvaluation {
    return (
        evaluation.mode === 'STANDARD' ||
        evaluation.mode === 'SURVEILLANCE' ||
        evaluation.mode === 'FULL'
    );
}

export function isSurveillanceOrFull(evaluation: PolicyEvaluationResult,): evaluation is SurveillancePolicyEvaluation | FullPolicyEvaluation {
    return (
        evaluation.mode === 'SURVEILLANCE' ||
        evaluation.mode === 'FULL'
    );
}

export function isFull(evaluation: PolicyEvaluationResult,): evaluation is FullPolicyEvaluation {
    return evaluation.mode === 'FULL';
}