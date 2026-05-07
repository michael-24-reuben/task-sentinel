export function requireFieldInObjOrDefault<T extends object, K extends PropertyKey, U>(
    obj: T,
    field: K,
    defaultValue: U
): K extends keyof T ? NonNullable<T[K]> | U : U {
    if (field in obj) {
        return ((obj as Record<K, unknown>)[field] ?? defaultValue) as any;
    }

    return defaultValue as any;
}