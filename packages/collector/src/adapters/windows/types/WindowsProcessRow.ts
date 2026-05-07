/**
 * Represents a single Windows process row emitted from a PowerShell script
 * and mapped into a TypeScript-friendly schema for visualization, telemetry,
 * and diagnostics.
 */
export interface WindowsProcessRow {
    /** Unique Windows process identifier (PID) for this process instance. */
    ProcessId?: number

    /** Indicates whether the process executable is digitally signed. */
    IsSigned?: boolean

    /** True if the executable signature chain validates successfully. */
    HasValidSignature?: boolean

    /** Publisher/subject extracted from the signing certificate, if available. */
    SignaturePublisher?: string

    /**
     * True if the executable resides in a commonly trusted system/application path
     * such as Program Files or Windows directories.
     */
    IsKnownPath?: boolean

    /** Total number of bytes read by the process since it started. */
    ReadTransferCount?: number

    /** Total time the process has been running, in seconds. */
    UptimeSeconds?: number

    /** Publisher/issuer metadata from the file’s digital signature, if available. */
    MetadataPublisher?: string

    /** Current number of active threads owned by the process. */
    ThreadCount?: number

    /** Aggregate disk throughput (read + write) in bytes per second. */
    DiskTotalBytesPerSecond?: number

    /** True if the process has at least one visible top-level window. */
    HasVisibleWindow?: boolean

    /** SHA-256 hash of the process executable, used for integrity and reputation checks. */
    SHA256?: string

    /** Amount of virtual memory reserved/committed by the process, in megabytes. */
    VirtualMemoryMb?: number

    /** Title of the main window associated with the process, if any. */
    WindowTitle?: string

    /** Parent process identifier (PPID) that spawned this process. */
    ParentProcessId?: number

    /** Size of the working set (resident memory) used by the process, in megabytes. */
    WorkingSetMb?: number

    /** Total number of write operations performed by the process since it started. */
    WriteOperationsCount?: number

    /** User account under which the process is running (e.g., DOMAIN\User). */
    User?: string

    /** Current disk read throughput for the process, in bytes per second. */
    DiskReadBytesPerSecond?: number

    /** Local time at which the process started, as a string (e.g., ISO 8601). */
    StartTime?: string

    /** CPU usage metric for the process (e.g., percentage or time slice, depending on collector). */
    CPU?: number

    /** Total number of bytes written by the process since it started. */
    WriteTransferCount?: number

    /** Windows scheduling priority class (e.g., Idle, BelowNormal, Normal, AboveNormal, High, RealTime). */
    PriorityClass?: string

    /** Number of open handles (files, registry keys, etc.) currently held by the process. */
    HandleCount?: number

    /** Amount of private committed memory used by the process, in megabytes. */
    PrivateMemoryMb?: number

    /** Fully qualified path to the process executable on disk. */
    ExecutablePath?: string

    /** Current disk write throughput for the process, in bytes per second. */
    DiskWriteBytesPerSecond?: number

    /** Short name of the process executable (e.g., "chrome.exe"). */
    Name?: string

    /** Total number of read operations performed by the process since it started. */
    ReadOperationsCount?: number

    /** Full command line used to start the process, including arguments. */
    CommandLine?: string

    /** Number of active TCP connections owned by the process. */
    TcpConnectionCount?: number

    /** Number of TCP sockets currently in the Listening state. */
    ListeningPortCount?: number

    /** Number of TCP sockets currently in the Established state. */
    EstablishedConnectionCount?: number
}

/*
(ProcessId|IsSigned|ReadTransferCount|UptimeSeconds|MetadataPublisher|ThreadCount|DiskTotalBytesPerSecond|HasVisibleWindow|SHA256|VirtualMemoryMb|WindowTitle|ParentProcessId|WorkingSetMb|WriteOperationsCount|User|DiskReadBytesPerSecond|StartTime|CPU|WriteTransferCount|PriorityClass|HandleCount|PrivateMemoryMb|ExecutablePath|DiskWriteBytesPerSecond|Name|ReadOperationsCount|CommandLine)

(EstablishedConnectionCount|SignaturePublisher|HasValidSignature|IsKnownPath|TcpConnectionCount|ListeningPortCount)
* */
