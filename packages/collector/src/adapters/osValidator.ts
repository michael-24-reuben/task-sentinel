import {OperatingSystem} from "../os/detectOperatingSystem.js";

export interface OSPrivilegeStatus {
    osKind: OperatingSystem;
    isAdmin: boolean;
    warnings: string[];
}

export interface OSPrivilegeValidator<S extends OSPrivilegeStatus> {
    validate(): Promise<S>;
}