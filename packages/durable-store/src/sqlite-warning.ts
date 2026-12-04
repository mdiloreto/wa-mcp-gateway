type EmitWarningFn = typeof process.emitWarning;

const SQLITE_EXPERIMENTAL_MESSAGE_REGEX = /sqlite is an experimental feature|\bnode:sqlite\b/i;

let originalEmitWarning: EmitWarningFn | null = null;
let filterInstalled = false;

export function isSqliteExperimentalWarning(
  warning: unknown,
  typeOrOptions?: unknown,
): boolean {
  let warningName = 'Warning';
  if (warning instanceof Error) {
    warningName = warning.name;
  } else if (typeof typeOrOptions === 'string') {
    warningName = typeOrOptions;
  } else if (
    typeof typeOrOptions === 'object' &&
    typeOrOptions !== null &&
    'type' in typeOrOptions &&
    typeof (typeOrOptions as { type?: unknown }).type === 'string'
  ) {
    warningName = (typeOrOptions as { type: string }).type;
  }

  if (warningName !== 'ExperimentalWarning') {
    return false;
  }

  const message =
    warning instanceof Error ? warning.message : typeof warning === 'string' ? warning : '';

  return SQLITE_EXPERIMENTAL_MESSAGE_REGEX.test(message);
}

/**
 * Installs an idempotent process.emitWarning filter that suppresses ONLY the
 * narrow `node:sqlite` ExperimentalWarning while allowing all other warnings
 * (including other ExperimentalWarnings) to propagate normally.
 */
export function installSqliteWarningFilter(): void {
  if (filterInstalled) {
    return;
  }

  const orig = process.emitWarning.bind(process);
  originalEmitWarning = orig;
  filterInstalled = true;

  const filteredEmitWarning = ((
    warning: string | Error,
    ...args: unknown[]
  ): void => {
    if (isSqliteExperimentalWarning(warning, args[0])) {
      return;
    }
    (orig as (w: string | Error, ...rest: unknown[]) => void)(warning, ...args);
  }) as EmitWarningFn;

  process.emitWarning = filteredEmitWarning;
}

export function uninstallSqliteWarningFilter(): void {
  if (!filterInstalled || originalEmitWarning === null) {
    return;
  }
  process.emitWarning = originalEmitWarning;
  originalEmitWarning = null;
  filterInstalled = false;
}
