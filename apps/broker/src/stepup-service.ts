import { existsSync, mkdirSync, unlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { GatewayError, type Account } from '@wa-mcp-gateway/core-contracts';
import {
  generateBaileysMessageId,
  type DurableStore,
  type StepUpChallengeRecord,
  type StepUpFactorRecord,
} from '@wa-mcp-gateway/durable-store';
import {
  DEFAULT_TOTP_DIGITS,
  DEFAULT_TOTP_PERIOD_SECONDS,
  DEFAULT_TOTP_WINDOW,
  STEP_UP_CHALLENGE_TTL_MS,
  STEP_UP_MAX_ATTEMPTS,
  assertStepUpGatedOp,
  buildTotpUri,
  computeStepUpOpHash,
  derivePassphraseKey,
  generateBootstrapSecret,
  generateOobStepUpCode,
  generateTotpSecret,
  hashBootstrapSecret,
  verifyOobStepUpCode,
  verifyPassphrase,
  verifyTotpCode,
  type PassphraseKeyMaterial,
  type StepUpChallengeMode,
  type StepUpFactorEnrollmentInput,
  type StepUpGatedOp,
} from '@wa-mcp-gateway/policy-guard';
import type { Logger } from 'pino';
import type { SlotRpcServer } from './slot-rpc-server.js';

export interface StepUpCredentialInput {
  readonly challengeId: string;
  readonly code?: string;
  readonly passphrase?: string;
}

export interface StepUpFactorPublicView {
  readonly id: string;
  readonly factorType: 'totp' | 'passphrase';
  readonly label: string;
  readonly active: boolean;
  readonly createdAt: string;
  readonly revokedAt: string | null;
}

export interface StepUpEnrollResponse {
  readonly factor: StepUpFactorPublicView;
  readonly totpProvisioning?: {
    readonly secretBase32: string;
    readonly otpauthUri: string;
  };
}

export interface StepUpChallengeResponse {
  readonly challengeId: string;
  readonly factorId: string;
  readonly factorType: 'totp' | 'passphrase';
  readonly mode: StepUpChallengeMode;
  readonly operation: StepUpGatedOp;
  readonly opHash: string;
  readonly expiresAt: string;
  readonly maxAttempts: number;
  readonly deliveredViaSelfChat?: boolean;
}

export interface BrokerStepUpServiceOptions {
  readonly store: DurableStore;
  readonly slotRpc: SlotRpcServer;
  readonly logger: Logger;
  readonly bootstrapSecretFilePath: string;
  readonly maxAttempts?: number;
  readonly challengeTtlMs?: number;
}

interface TotpStoredMetadata {
  readonly secretBase32: string;
  readonly periodSeconds: number;
  readonly digits: number;
  readonly window: number;
  readonly lastAcceptedStep: number | null;
}

function toPublicFactorView(record: StepUpFactorRecord): StepUpFactorPublicView {
  return {
    id: record.id,
    factorType: record.factorType,
    label: record.label,
    active: record.active,
    createdAt: record.createdAt,
    revokedAt: record.revokedAt,
  };
}

function parseTotpMetadata(metadata: Record<string, unknown>): TotpStoredMetadata {
  const secretBase32 = typeof metadata.secretBase32 === 'string' ? metadata.secretBase32 : '';
  const periodSeconds =
    typeof metadata.periodSeconds === 'number'
      ? metadata.periodSeconds
      : DEFAULT_TOTP_PERIOD_SECONDS;
  const digits = typeof metadata.digits === 'number' ? metadata.digits : DEFAULT_TOTP_DIGITS;
  const window = typeof metadata.window === 'number' ? metadata.window : DEFAULT_TOTP_WINDOW;
  const lastAcceptedStep =
    typeof metadata.lastAcceptedStep === 'number' ? metadata.lastAcceptedStep : null;
  if (secretBase32.length === 0) {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'Corrupted TOTP factor metadata');
  }
  return { secretBase32, periodSeconds, digits, window, lastAcceptedStep };
}

function parsePassphraseMetadata(metadata: Record<string, unknown>): PassphraseKeyMaterial {
  const saltHex = typeof metadata.saltHex === 'string' ? metadata.saltHex : '';
  const derivedKeyHex = typeof metadata.derivedKeyHex === 'string' ? metadata.derivedKeyHex : '';
  const params = metadata.params as Partial<PassphraseKeyMaterial['params']> | undefined;
  if (
    saltHex.length === 0 ||
    derivedKeyHex.length === 0 ||
    typeof params?.N !== 'number' ||
    typeof params.r !== 'number' ||
    typeof params.p !== 'number' ||
    typeof params.keyLength !== 'number'
  ) {
    throw new GatewayError('ERR_STEP_UP_INVALID', 'Corrupted passphrase factor metadata');
  }
  return {
    saltHex,
    derivedKeyHex,
    params: {
      N: params.N,
      r: params.r,
      p: params.p,
      keyLength: params.keyLength,
    },
  };
}

function prepareFactorEnrollment(input: StepUpFactorEnrollmentInput): {
  readonly metadata: Record<string, unknown>;
  readonly totpProvisioning?: { readonly secretBase32: string; readonly otpauthUri: string };
} {
  if (input.label.trim().length === 0) {
    throw new GatewayError('ERR_VALIDATION', 'Step-up factor label must not be empty');
  }

  if (input.factorType === 'totp') {
    const secretBase32 = input.secretBase32 ?? generateTotpSecret().secretBase32;
    const periodSeconds = input.periodSeconds ?? DEFAULT_TOTP_PERIOD_SECONDS;
    const digits = input.digits ?? DEFAULT_TOTP_DIGITS;
    const window = input.window ?? DEFAULT_TOTP_WINDOW;

    const otpauthUri = buildTotpUri({
      secretBase32,
      issuer: input.issuer ?? 'wa-mcp-gateway',
      accountName: input.accountName ?? input.label,
      digits,
      periodSeconds,
    });
    // Validate Base32 secret before persisting.
    verifyTotpCode(secretBase32, '0'.repeat(digits), {
      timestampMs: 0,
      periodSeconds,
      digits,
      window: 0,
    });

    return {
      metadata: {
        secretBase32,
        periodSeconds,
        digits,
        window,
        lastAcceptedStep: null,
      },
      totpProvisioning: {
        secretBase32,
        otpauthUri,
      },
    };
  }

  const keyMaterial = derivePassphraseKey(input.passphrase, {
    ...(input.minLength !== undefined ? { minLength: input.minLength } : {}),
  });
  return {
    metadata: {
      saltHex: keyMaterial.saltHex,
      derivedKeyHex: keyMaterial.derivedKeyHex,
      params: keyMaterial.params,
    },
  };
}

/**
 * Coordinates durable step-up bootstrap, factor enrollment/rotation,
 * operation-bound TOTP/passphrase verification, and WhatsApp self-chat OOB delivery.
 */
export class BrokerStepUpService {
  private readonly store: DurableStore;
  private readonly slotRpc: SlotRpcServer;
  private readonly logger: Logger;
  private readonly bootstrapSecretFilePath: string;
  private readonly maxAttempts: number;
  private readonly challengeTtlMs: number;
  private readonly totpLastAcceptedStep = new Map<string, number>();

  public constructor(options: BrokerStepUpServiceOptions) {
    this.store = options.store;
    this.slotRpc = options.slotRpc;
    this.logger = options.logger;
    this.bootstrapSecretFilePath = path.resolve(options.bootstrapSecretFilePath);
    this.maxAttempts = options.maxAttempts ?? STEP_UP_MAX_ATTEMPTS;
    this.challengeTtlMs = options.challengeTtlMs ?? STEP_UP_CHALLENGE_TTL_MS;
  }

  /**
   * Initializes a one-time owner-readable bootstrap secret file on first run
   * if step-up has not been bootstrapped or enrolled yet.
   */
  public ensureBootstrapInitialized(): { readonly initializedNewSecret: boolean } {
    const existing = this.store.stepUp.getBootstrapState();
    if (existing !== null || this.store.stepUp.hasEnrolledFactor()) {
      // Load persisted lastAcceptedStep values for active TOTP factors.
      for (const factor of this.store.stepUp.listActiveFactors()) {
        if (factor.factorType === 'totp' && typeof factor.metadata.lastAcceptedStep === 'number') {
          this.totpLastAcceptedStep.set(factor.id, factor.metadata.lastAcceptedStep);
        }
      }
      return { initializedNewSecret: false };
    }

    const generated = generateBootstrapSecret();
    this.store.stepUp.initBootstrapSecretHash(generated.secretHash);

    const parentDir = path.dirname(this.bootstrapSecretFilePath);
    if (!existsSync(parentDir)) {
      mkdirSync(parentDir, { recursive: true, mode: 0o700 });
    }
    writeFileSync(this.bootstrapSecretFilePath, `${generated.plaintextSecret}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    this.logger.info(
      { bootstrapSecretFile: this.bootstrapSecretFilePath },
      'Generated one-time step-up bootstrap secret for wa-owner init',
    );
    return { initializedNewSecret: true };
  }

  public isEnrolled(): boolean {
    return this.store.stepUp.hasEnrolledFactor();
  }

  public assertEnrolled(): void {
    if (!this.isEnrolled()) {
      throw new GatewayError('ERR_STEP_UP_NOT_ENROLLED');
    }
  }

  /**
   * One-time `wa-owner init`: consumes bootstrap secret and enrolls first factor.
   */
  public bootstrapInit(input: {
    readonly bootstrapSecret: string;
    readonly factor: StepUpFactorEnrollmentInput;
  }): StepUpEnrollResponse {
    if (input.bootstrapSecret.trim().length === 0) {
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Bootstrap secret is required');
    }
    const prepared = prepareFactorEnrollment(input.factor);
    const presentedSecretHash = hashBootstrapSecret(input.bootstrapSecret.trim());

    const factor = this.store.stepUp.consumeBootstrapAndEnrollFactor({
      presentedSecretHash,
      factorType: input.factor.factorType,
      label: input.factor.label.trim(),
      metadata: prepared.metadata,
    });

    // Best-effort removal of consumed one-time bootstrap secret file on disk.
    if (existsSync(this.bootstrapSecretFilePath)) {
      try {
        unlinkSync(this.bootstrapSecretFilePath);
      } catch {
        // Ignore if already removed by operator.
      }
    }

    this.store.audit.append({
      severity: 'info',
      eventType: 'stepup_bootstrap_initialized',
      actorType: 'owner',
      actorId: 'owner',
      metadata: {
        factorId: factor.id,
        factorType: factor.factorType,
        label: factor.label,
      },
    });

    return {
      factor: toPublicFactorView(factor),
      ...(prepared.totpProvisioning !== undefined
        ? { totpProvisioning: prepared.totpProvisioning }
        : {}),
    };
  }

  /**
   * Creates an operation-bound step-up challenge (`factor` or WhatsApp `oob_self_chat`).
   */
  public async createChallenge(input: {
    readonly operation: StepUpGatedOp;
    readonly params: unknown;
    readonly mode?: StepUpChallengeMode;
    readonly factorId?: string;
    readonly accountId?: string;
  }): Promise<StepUpChallengeResponse> {
    this.assertEnrolled();
    assertStepUpGatedOp(input.operation);

    const factor = this.resolveActiveFactor(input.factorId);
    const mode: StepUpChallengeMode = input.mode ?? 'factor';
    const opHash = computeStepUpOpHash(input.operation, input.params);

    if (mode === 'oob_self_chat') {
      const account = this.resolveOobSelfChatAccount(input.accountId);
      const selfJid = account.pnJid ?? account.lidJid;
      if (selfJid === null || account.slotId === null) {
        throw new GatewayError(
          'ERR_ACCOUNT_NOT_LINKED',
          'Account must be linked with a known self PN or LID JID for self-chat OOB step-up',
        );
      }
      if (!this.slotRpc.isSlotOnline(account.slotId)) {
        throw new GatewayError('ERR_SLOT_OFFLINE', `Slot '${account.slotId}' is offline`);
      }

      const generated = generateOobStepUpCode(opHash);
      const challenge = this.store.stepUp.createChallenge({
        factorId: factor.id,
        operation: input.operation,
        opHash,
        codeHash: generated.codeHash,
        maxAttempts: this.maxAttempts,
        ttlMs: this.challengeTtlMs,
      });

      // Deliver plaintext confirmation code strictly over WhatsApp self-chat.
      // NEVER write to `outbox`, `messages`, logs, or `audit_events`!
      const oobMessageText = [
        `[wa-mcp-gateway step-up]`,
        `Operation: ${input.operation}`,
        `Code: ${generated.plaintextCode}`,
        `Expires: ${challenge.expiresAt}`,
      ].join('\n');

      const sendResult = await this.slotRpc.sendText(account.slotId, {
        outboxId: `oob_stepup_${challenge.id}`,
        messageId: generateBaileysMessageId(),
        recipientJid: selfJid,
        text: oobMessageText,
      });

      if (sendResult.outcome !== 'written') {
        throw new GatewayError(
          sendResult.errorCode,
          'Failed to deliver self-chat OOB step-up code',
        );
      }

      this.store.audit.append({
        severity: 'info',
        eventType: 'stepup_oob_challenge_sent',
        actorType: 'owner',
        actorId: 'owner',
        accountId: account.id,
        payloadHash: opHash,
        metadata: {
          challengeId: challenge.id,
          operation: input.operation,
          deliveryMode: 'oob_self_chat',
        },
      });

      return {
        challengeId: challenge.id,
        factorId: factor.id,
        factorType: factor.factorType,
        mode: 'oob_self_chat',
        operation: input.operation,
        opHash,
        expiresAt: challenge.expiresAt,
        maxAttempts: challenge.maxAttempts,
        deliveredViaSelfChat: true,
      };
    }

    const challenge = this.store.stepUp.createChallenge({
      factorId: factor.id,
      operation: input.operation,
      opHash,
      codeHash: null,
      maxAttempts: this.maxAttempts,
      ttlMs: this.challengeTtlMs,
    });

    return {
      challengeId: challenge.id,
      factorId: factor.id,
      factorType: factor.factorType,
      mode: 'factor',
      operation: input.operation,
      opHash,
      expiresAt: challenge.expiresAt,
      maxAttempts: challenge.maxAttempts,
    };
  }

  /**
   * Verifies operation-bound step-up confirmation on a sensitive Owner Plane operation.
   */
  public verifyOperationStepUp(input: {
    readonly operation: StepUpGatedOp;
    readonly params: unknown;
    readonly stepUp: StepUpCredentialInput | undefined;
    readonly now?: Date;
  }): StepUpChallengeRecord {
    this.assertEnrolled();
    assertStepUpGatedOp(input.operation);

    if (input.stepUp === undefined || input.stepUp.challengeId.trim().length === 0) {
      throw new GatewayError(
        'ERR_STEP_UP_REQUIRED',
        `Operation '${input.operation}' requires operation-bound step-up confirmation`,
      );
    }

    const nowDate = input.now ?? new Date();
    const expectedOpHash = computeStepUpOpHash(input.operation, input.params);
    const challenge = this.store.stepUp.getChallengeById(input.stepUp.challengeId);

    if (challenge === null) {
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Step-up challenge not found');
    }

    const factor = this.store.stepUp.getFactorById(challenge.factorId);
    if (!factor?.active || factor.revokedAt !== null) {
      throw new GatewayError('ERR_STEP_UP_INVALID', 'Step-up factor is no longer active');
    }

    let verified = false;
    let matchedTotpStep: number | null = null;

    if (challenge.codeHash !== null) {
      // OOB self-chat challenge
      const presentedCode = input.stepUp.code ?? '';
      verified = verifyOobStepUpCode(presentedCode, expectedOpHash, challenge.codeHash);
    } else if (factor.factorType === 'totp') {
      const meta = parseTotpMetadata(factor.metadata);
      const lastAcceptedStep =
        this.totpLastAcceptedStep.get(factor.id) ?? meta.lastAcceptedStep ?? null;
      const totpRes = verifyTotpCode(meta.secretBase32, input.stepUp.code ?? '', {
        timestampMs: nowDate.getTime(),
        periodSeconds: meta.periodSeconds,
        digits: meta.digits,
        window: meta.window,
        lastAcceptedStep,
      });
      if (totpRes.valid) {
        verified = true;
        matchedTotpStep = totpRes.matchedStep;
      }
    } else {
      const keyMaterial = parsePassphraseMetadata(factor.metadata);
      const presented = input.stepUp.passphrase ?? input.stepUp.code ?? '';
      verified = verifyPassphrase(presented, keyMaterial);
    }

    // Record attempt atomically (enforces expiry, maxAttempts lockout, opHash binding, and single-use).
    const updated = this.store.stepUp.recordChallengeAttempt({
      challengeId: challenge.id,
      expectedOpHash,
      verified,
      now: nowDate,
    });

    if (matchedTotpStep !== null) {
      this.totpLastAcceptedStep.set(factor.id, matchedTotpStep);
      const updatedMeta = {
        ...factor.metadata,
        lastAcceptedStep: matchedTotpStep,
      };
      this.store.database.db
        .prepare('UPDATE stepup_factors SET metadata_json = ? WHERE id = ?')
        .run(JSON.stringify(updatedMeta), factor.id);
    }

    return updated;
  }

  /**
   * Step-up-gated factor enrollment / rotation (`wa-owner stepup enroll`).
   */
  public enrollFactorWithStepUp(input: {
    readonly factor: StepUpFactorEnrollmentInput;
    readonly deactivateExisting?: boolean;
    readonly stepUp: StepUpCredentialInput | undefined;
  }): StepUpEnrollResponse {
    const deactivateExisting = input.deactivateExisting ?? true;
    const canonicalParams = {
      factorType: input.factor.factorType,
      label: input.factor.label.trim(),
      deactivateExisting,
    };

    this.verifyOperationStepUp({
      operation: 'stepup:enroll',
      params: canonicalParams,
      stepUp: input.stepUp,
    });

    const prepared = prepareFactorEnrollment(input.factor);
    const enrolled = this.store.stepUp.enrollFactor({
      factorType: input.factor.factorType,
      label: input.factor.label.trim(),
      metadata: prepared.metadata,
      deactivateExisting,
    });

    this.store.audit.append({
      severity: 'info',
      eventType: 'stepup_factor_enrolled',
      actorType: 'owner',
      actorId: 'owner',
      metadata: {
        factorId: enrolled.id,
        factorType: enrolled.factorType,
        label: enrolled.label,
        deactivateExisting,
      },
    });

    return {
      factor: toPublicFactorView(enrolled),
      ...(prepared.totpProvisioning !== undefined
        ? { totpProvisioning: prepared.totpProvisioning }
        : {}),
    };
  }

  private resolveActiveFactor(factorId?: string): StepUpFactorRecord {
    if (factorId !== undefined) {
      const factor = this.store.stepUp.getFactorById(factorId);
      if (!factor?.active || factor.revokedAt !== null) {
        throw new GatewayError('ERR_STEP_UP_NOT_ENROLLED', 'Requested step-up factor is not active');
      }
      return factor;
    }
    const active = this.store.stepUp.listActiveFactors();
    const first = active[0];
    if (first === undefined) {
      throw new GatewayError('ERR_STEP_UP_NOT_ENROLLED');
    }
    return first;
  }

  private resolveOobSelfChatAccount(accountId?: string): Account {
    if (accountId !== undefined) {
      const account = this.store.accounts.getById(accountId);
      if (account === null) {
        throw new GatewayError('ERR_NOT_FOUND', `Account '${accountId}' not found`);
      }
      return account;
    }

    const accounts = this.store.accounts.list();
    const linked = accounts.find(
      (a) =>
        a.slotId !== null &&
        this.slotRpc.isSlotOnline(a.slotId) &&
        (a.pnJid !== null || a.lidJid !== null),
    );
    if (linked === undefined) {
      throw new GatewayError(
        'ERR_ACCOUNT_NOT_LINKED',
        'No online linked account with self PN/LID identity is available for self-chat OOB step-up',
      );
    }
    return linked;
  }
}
