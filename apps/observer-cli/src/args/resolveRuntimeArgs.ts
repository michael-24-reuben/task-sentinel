import {
    aliasesForScriptSections,
    approveProcessCollectionFields,
    FULL_AUDIT, FULL_PROFILE, LIGHT_PROFILE,
    LIGHT_SCAN, STANDARD_PROFILE, STANDARD_SCAN,
    SURVEILLANCE_PROFILE,
    SURVEILLANCE_SCAN,
    ProcessCollectionProfile,
    resolveScanSections,
    type ScriptSection,
} from "@task-sentinel/collector";
import {PolicyEvaluationMode} from "@task-sentinel/policy-engine";
import {CliOptions, DEFAULT_OPTIONS} from "../types/cliOptions.js";
import {ArgResolution, CliArgStream} from "../cli/CliArgStream.js";
import {parseAndRun} from "../commands/completionCommand.js";

let SCAN_LEVEL_MODE: PolicyEvaluationMode = DEFAULT_OPTIONS.scanLevelMode;

const MODE_TO_SCAN_LEVEL = {
    LIGHT: LIGHT_SCAN,
    STANDARD: STANDARD_SCAN,
    SURVEILLANCE: SURVEILLANCE_SCAN,
    FULL: FULL_AUDIT,
} as const satisfies Record<PolicyEvaluationMode, ScriptSection[]>;

const MODE_SELECTIONS = [
    'LIGHT',
    'STANDARD',
    'SURVEILLANCE',
    'FULL',
] as const satisfies readonly PolicyEvaluationMode[];

type ModeSelection = (typeof MODE_SELECTIONS)[number];

function toModeSelection(value: string): ModeSelection | undefined {
    const normalized = value.toUpperCase();

    return (MODE_SELECTIONS as readonly string[]).includes(normalized)
        ? normalized as ModeSelection
        : undefined;
}

function readInlineValue(arg: string, key: string): string | undefined {
    const prefix = `${key}=`;

    if (!arg.startsWith(prefix)) {
        return undefined;
    }

    return arg.slice(prefix.length).trim();
}

function parsePositiveNumber(value: string | undefined): number | undefined {
    if (!value) return undefined;

    const parsed = Number(value);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : undefined;
}

function setFirstNumber(currentValue: number | undefined, nextValue: string | undefined,): number | undefined {
    if (currentValue !== undefined) {
        return currentValue;
    }

    return parsePositiveNumber(nextValue);
}

function profileFromScanSections(sections: readonly ScriptSection[]): ProcessCollectionProfile {
    return approveProcessCollectionFields(
        aliasesForScriptSections(sections),
    );
}

function resolveSelectedMode(arg: string): PolicyEvaluationMode | undefined {
    for (const mode of MODE_SELECTIONS) {
        if (arg === `--${mode}`) {
            return mode;
        }
    }

    return undefined;
}

function stringToProcessCollectionProfile(str: string): ProcessCollectionProfile {
    if (!str) return DEFAULT_OPTIONS.profile;

    switch (str.toUpperCase()) {
        case 'LIGHT':
            SCAN_LEVEL_MODE = 'LIGHT';
            return LIGHT_PROFILE;
        case 'STANDARD':
            SCAN_LEVEL_MODE = 'STANDARD';
            return STANDARD_PROFILE;
        case 'SURVEILLANCE':
            SCAN_LEVEL_MODE = 'SURVEILLANCE';
            return SURVEILLANCE_PROFILE;
        case 'FULL':
            SCAN_LEVEL_MODE = 'FULL';
            return FULL_PROFILE;
        default:
            SCAN_LEVEL_MODE = DEFAULT_OPTIONS.scanLevelMode;
            return DEFAULT_OPTIONS.profile;
    }
}

function stringToScriptSection(str: string): ScriptSection[] {
    if (!str) return DEFAULT_OPTIONS.scanLevel;

    const level = str.toUpperCase();
    switch (level) {
        case 'LIGHT': {
            return LIGHT_SCAN;
        }
        case 'STANDARD': {
            return STANDARD_SCAN;
        }
        case 'SURVEILLANCE': {
            return SURVEILLANCE_SCAN;
        }
        case 'FULL': {
            return FULL_AUDIT;
        }
        default: {
            // identity, telemetry, resources, trust, deep, network, disk, gpu, window, security, all
            const scanFields = resolveScanSections(
                level.split(',').map((field) => field.trim()),
            );

            if (scanFields.length === 0) {
                console.log(`[SCAN LEVEL] No valid scan fields found, defaulting...`);
                return DEFAULT_OPTIONS.scanLevel;
            } else {
                const profileAliases = aliasesForScriptSections(scanFields);

                if (profileAliases.length === 0) {
                    console.log(`[SCAN LEVEL] Scan fields produced no profile aliases, defaulting...`);
                    return DEFAULT_OPTIONS.scanLevel;
                }

                approveProcessCollectionFields(profileAliases);

                return scanFields;
            }
        }
    }
}


function byPropertyName(argName: string) {
    return (nextArg: string) => {
        return nextArg === argName || nextArg.startsWith(`${argName}=`);
    };
}

function resolveObserveContext(stream: CliArgStream<CliOptions>) {
    if (stream.done) {return undefined;}
    const resolver = ArgResolution.any<CliOptions>((arg, _stream, ctx) => {

        const interval = readInlineValue(arg, '--interval');
        if (interval !== undefined) {
            ctx.intervalMs = setFirstNumber(ctx.intervalMs, interval) ?? DEFAULT_OPTIONS.intervalMs;
            return;
        }

        const sampleWindow = readInlineValue(arg, '--sample-window');
        if (sampleWindow !== undefined) {
            ctx.sampleWindowMs = setFirstNumber(ctx.sampleWindowMs, sampleWindow) ?? DEFAULT_OPTIONS.sampleWindowMs;
            return;
        }

        const cpuSpike = readInlineValue(arg, '--cpu-spike');
        if (cpuSpike !== undefined) {
            ctx.cpuSpikePercent = setFirstNumber(ctx.cpuSpikePercent, cpuSpike) ?? DEFAULT_OPTIONS.cpuSpikePercent;
            return;
        }

        const memorySurge = readInlineValue(arg, '--memory-surge');
        if (memorySurge !== undefined) {
            ctx.memorySurgeMb = setFirstNumber(ctx.memorySurgeMb, memorySurge) ?? DEFAULT_OPTIONS.memorySurgeMb;
            return;
        }

        const maxScans = readInlineValue(arg, '--max-scans');
        if (maxScans !== undefined) {
            ctx.maxScans = setFirstNumber(ctx.maxScans, maxScans) ?? DEFAULT_OPTIONS.maxScans;

            // `--max-scans=*` and `--once` conflict.
            // First one wins; later conflicting args are ignored.
            stream.blacklist.add('--once');

            return;
        }

        switch (arg) {
            case '--once':
                ctx.once = true;

                // Block both inline and split forms.
                stream.blacklist.add(byPropertyName('--max-scans'));

                return;

            case '--no-clear':
                ctx.clearScreen = false;
                return;

            case '--require-admin':
                ctx.requireAdmin = true;
                return;
        }
    });

    return stream.consumeAll(resolver);
}

function resolveOnObserveRequest(stream: CliArgStream<CliOptions>, remainingPrimaryArgs = 2,): void {
    if (stream.done) return;

    const resolver = ArgResolution.any<CliOptions>((arg, stream, ctx) => {
        if (['--help', '-h'].includes(arg)) {
            // TODO: Implement help log in the future
            stream.close();
            return;
        }

        let matched = false;

        const normalizedArg = arg.toUpperCase();
        const scanLevelMode = resolveSelectedMode(normalizedArg);

        if (scanLevelMode) {
            matched = true;

            const scanLevelElement = MODE_TO_SCAN_LEVEL[scanLevelMode];

            ctx.scanLevelMode = scanLevelMode;
            ctx.scanLevel = scanLevelElement;
            ctx.profile = profileFromScanSections(scanLevelElement);

            stream.blacklist.add((nextArg: string) => {
                if (!nextArg.startsWith('--')) return false;
                return toModeSelection(nextArg.slice(2)) !== undefined;
            });

            // Mode does not reduce the pair lookup budget.
        } else {
            const profile = readInlineValue(arg, '--profile');

            if (profile !== undefined) {
                matched = true;
                remainingPrimaryArgs -= 1;

                ctx.profile = stringToProcessCollectionProfile(profile);
                ctx.scanLevelMode = SCAN_LEVEL_MODE;

                stream.blacklist.add(byPropertyName('--profile'));
            }

            const scanLevel = readInlineValue(arg, '--scan-level');

            if (scanLevel !== undefined) {
                matched = true;
                remainingPrimaryArgs -= 1;

                ctx.scanLevel = stringToScriptSection(scanLevel);

                // Custom scan-level implies FULL only when profile was not already supplied.
                if (ctx.profile === undefined) {
                    ctx.scanLevelMode = 'FULL';
                }

                stream.blacklist.add(byPropertyName('--scan-level'));
            }
        }

        if (!matched || remainingPrimaryArgs <= 0) {
            resolveObserveContext(stream);
            return;
        }

        stream.consumeCurrent();
        resolveOnObserveRequest(stream, remainingPrimaryArgs);
    });

    stream.handleCurrent(resolver);
}

function resolveOnHelpRequest() {
    console.log(`Usage: observer [options]

Options:
  --interval=<ms>        Set the scan interval in milliseconds
  --sample-window=<ms>  Set the sample window duration in milliseconds
  --cpu-spike=<percent> Set the CPU spike threshold as a percentage
  --memory-surge=<mb>   Set the memory surge threshold in megabytes
  --max-scans=<number>  Set the maximum number of scans to perform

  --once                 Run a single scan and exit
  --no-clear             Do not clear the console between scans
  --require-admin        Require administrative privileges to run

  --profile=<name>      Use a predefined profile (LIGHT, STANDARD, SURVEILLANCE, FULL)
  --scan-level=<level>  Set the scan level (LIGHT, STANDARD, SURVEILLANCE, FULL or comma-separated fields)

Examples:
  observer --interval=10000 --cpu-spike=30
  observer --once --profile=FULL
  observer --scan-level=identity,resources,network
                `);
}

export function resolveRuntimeArgs(args: string[]): CliOptions {
    let exit: boolean = false;

    const options: CliOptions = DEFAULT_OPTIONS;
    const argStream: CliArgStream<CliOptions> = new CliArgStream(args, options);
    let resolution = ArgResolution.any<CliOptions>(async (arg, stream, ctx) => {
        switch (arg) {
            case '--help':
            case '-h':
                resolveOnHelpRequest();
                exit = true;
                return;

            case 'observe':
                // Iterate over to the next argument instead of awaiting completion
                stream.consumeCurrent();
                resolveOnObserveRequest(stream);
                return;

            case 'completion':
                // Handle completion command (e.g., "task-sentinel completion powershell")
                await parseAndRun([...stream.upcoming]);
                exit = true;
                return;

            case 'logs':
                console.log('To be implemented soon!!!');
                // stream.consumeCurrent();
                // resolveOnLogsRequest(stream);
                return;

            default:
                console.log('Invalid command. Use "observer --help" for usage information.');
                exit = true;
                return;
        }
    });
    argStream.handleCurrent(resolution);

    if (exit) {process.exit(0);}

    return options;
}
