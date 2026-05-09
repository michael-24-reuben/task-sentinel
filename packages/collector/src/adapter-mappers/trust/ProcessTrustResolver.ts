import type {ProcessTrustSignals} from '@task-sentinel/shared';
import {RawProcess} from "../../../types.js";

export interface ProcessTrustResolver {
    resolve(rawProcess: RawProcess): Promise<ProcessTrustSignals>;
}