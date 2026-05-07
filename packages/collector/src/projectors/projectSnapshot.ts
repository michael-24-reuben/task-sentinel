import {ActiveProcessSnapshot, emptyProcessSnapshot} from "@task-sentinel/shared";

type Primitive =
    | string
    | number
    | boolean
    | bigint
    | symbol
    | null
    | undefined
    | Date
    | Function;

export type DotPath<T> = {
    [K in keyof T & string]:
    T[K] extends Primitive ? K : T[K] extends Array<unknown>
        ? K : K | `${K}.${DotPath<T[K]>}`;
}[keyof T & string];

export type SnapshotField = DotPath<ActiveProcessSnapshot>;

export interface SnapshotProjection {
    omit?: SnapshotField[];
}


function setByPath<T extends object>(target: T, path: string, value: unknown,): void {
    const parts = path.split(".");

    let cursor: Record<string, unknown> = target as Record<string, unknown>;

    for (let index = 0; index < parts.length - 1; index++) {
        const part = parts[index];

        const next = cursor[part];

        if (!next || typeof next !== "object") {
            cursor[part] = {};
        }

        cursor = cursor[part] as Record<string, unknown>;
    }

    const finalKey = parts[parts.length - 1];
    cursor[finalKey] = value;
}

export function projectSnapshot(snapshot: ActiveProcessSnapshot, projection: SnapshotProjection = {},): ActiveProcessSnapshot {
    const omit = new Set<SnapshotField>(projection.omit ?? []);

    const projected = structuredClone(snapshot) as ActiveProcessSnapshot;

    for (const emitEntry of omit) {
        setByPath(
            projected,
            emitEntry,
            emptyProcessSnapshot.select(emitEntry),
        );
    }

    return projected;
}
