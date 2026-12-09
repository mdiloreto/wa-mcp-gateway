import { chmodSync, existsSync, mkdirSync, unlinkSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import path from 'node:path';
import {
  AccountRoleSchema,
  AccountStatusSchema,
  AliasTypeSchema,
  GatewayError,
  MandateApprovalModeSchema,
  OutboxStatusSchema,
  OwnerAccountUpdateBodySchema,
  OwnerChatBackfillBodySchema,
  OwnerGroupCreateBodySchema,
  OwnerMandateCreateBodySchema,
  OwnerMandateRenewBodySchema,
  OwnerStepUpCredentialSchema,
  PolicyProfileSchema,
  TokenScopeSchema,
} from '@wa-mcp-gateway/core-contracts';
import { STEP_UP_GATED_OPS } from '@wa-mcp-gateway/policy-guard';
import { z } from 'zod';
import type { AccountLinkStreamEvent, BrokerCore } from './broker-core.js';
import { parsePositiveIntQuery, readJsonBody, sendErrorResponse, sendJson } from './http-utils.js';

export const DEFAULT_OWNER_SOCKET_PATH = '/run/wa-gateway/owner.sock';

const MAX_OWNER_CONTROL_BODY_BYTES = 1024 * 1024; // 1 MiB
const MAX_OWNER_MEDIA_BODY_BYTES = 96 * 1024 * 1024; // ~64 MiB decoded base64 + JSON envelope

const StepUpCredentialSchema = OwnerStepUpCredentialSchema;

const FactorEnrollSchema = z.discriminatedUnion('factorType', [
  z.strictObject({
    factorType: z.literal('totp'),
    label: z.string().min(1).max(128),
    secretBase32: z.string().min(1).optional(),
    issuer: z.string().min(1).max(128).optional(),
    accountName: z.string().min(1).max(128).optional(),
  }),
  z.strictObject({
    factorType: z.literal('passphrase'),
    label: z.string().min(1).max(128),
    passphrase: z.string().min(1),
  }),
]);

const OwnerInitBodySchema = z.strictObject({
  bootstrapSecret: z.string().min(1),
  factor: FactorEnrollSchema,
});

const OwnerChallengeBodySchema = z.strictObject({
  operation: z.enum(STEP_UP_GATED_OPS),
  params: z.unknown(),
  mode: z.enum(['factor', 'oob_self_chat']).optional(),
  factorId: z.string().min(1).optional(),
  accountId: z.string().min(1).optional(),
});

const OwnerEnrollFactorBodySchema = z.strictObject({
  factor: FactorEnrollSchema,
  deactivateExisting: z.boolean().optional(),
  stepUp: StepUpCredentialSchema.optional(),
});

const OwnerAccountAddBodySchema = z.strictObject({
  id: z.string().min(1).max(128),
  displayName: z.string().min(1).max(128).optional(),
  role: AccountRoleSchema.optional(),
  slotId: z.string().min(1).optional(),
  pnJid: z.string().min(1).nullable().optional(),
  lidJid: z.string().min(1).nullable().optional(),
});

const OwnerAccountIdentityBodySchema = z.strictObject({
  pnJid: z.string().min(1).nullable().optional(),
  lidJid: z.string().min(1).nullable().optional(),
  status: AccountStatusSchema.optional(),
});

const OwnerAccountLinkBodySchema = z.strictObject({
  mode: z.enum(['qr', 'pairing_code']),
  phoneNumberE164: z.string().min(1).optional(),
  stream: z.boolean().optional(),
  maxEvents: z.number().int().min(1).max(50).optional(),
  timeoutMs: z.number().int().min(100).max(120_000).optional(),
  stepUp: StepUpCredentialSchema.optional(),
});

const OwnerStepUpOnlyBodySchema = z.strictObject({
  stepUp: StepUpCredentialSchema.optional(),
});

const OwnerAliasAddBodySchema = z.strictObject({
  accountId: z.string().min(1),
  alias: z.string().min(1).max(128),
  jid: z.string().min(1),
  altJids: z.array(z.string().min(1)).optional(),
  type: AliasTypeSchema,
  displayName: z.string().min(1).max(128),
  allowlisted: z.boolean().optional(),
  stepUp: StepUpCredentialSchema.optional(),
});

const OwnerAliasUpdateBodySchema = z.strictObject({
  alias: z.string().min(1).max(128).optional(),
  jid: z.string().min(1).optional(),
  altJids: z.array(z.string().min(1)).optional(),
  type: AliasTypeSchema.optional(),
  displayName: z.string().min(1).max(128).optional(),
  allowlisted: z.boolean().optional(),
  stepUp: StepUpCredentialSchema.optional(),
});

const OwnerPolicyQuotasSchema = z.strictObject({
  maxMessagesPerMinute: z.number().int().min(1).optional(),
  maxMediaBytesPerToken: z.number().int().min(1).optional(),
  maxMediaFilesPerToken: z.number().int().min(1).optional(),
  maxMediaStagesPerMinute: z.number().int().min(1).optional(),
});

const OwnerPolicySetBodySchema = z.strictObject({
  aliasId: z.string().min(1).nullable().optional(),
  profiles: z.array(PolicyProfileSchema).min(1),
  approvalDefault: MandateApprovalModeSchema.optional(),
  quotas: OwnerPolicyQuotasSchema.optional(),
  stepUp: StepUpCredentialSchema.optional(),
});

const OwnerTokenIssueBodySchema = z.strictObject({
  name: z.string().min(1).max(128),
  accountIds: z.array(z.string().min(1)),
  scopes: z.array(TokenScopeSchema).min(1),
  expiresAt: z.string().min(1).nullable().optional(),
  readAliasIds: z.array(z.string().min(1)).min(1).nullable().optional(),
  identityAliasIds: z.array(z.string().min(1)).min(1).nullable().optional(),
  replacesTokenId: z.string().min(1).optional(),
  stepUp: StepUpCredentialSchema.optional(),
});

const OwnerOutboxResolveBodySchema = z.strictObject({
  status: z.enum(['delivered', 'failed']),
  stepUp: StepUpCredentialSchema.optional(),
});

const OwnerMediaStageBodySchema = z.strictObject({
  accountId: z.string().min(1),
  mimeType: z.string().min(1),
  fileName: z.string().min(1).max(255),
  contentBase64: z.string().min(1),
  tokenId: z.string().min(1).optional(),
  stepUp: StepUpCredentialSchema.optional(),
});

const OwnerBackupBodySchema = z.strictObject({
  filename: z.string().min(1),
  stepUp: StepUpCredentialSchema.optional(),
});

const AuditSeveritySchema = z.enum(['info', 'warn', 'high', 'critical']);

export interface OwnerSocketServerOptions {
  readonly core: BrokerCore;
  readonly socketPath?: string;
}

const ACCOUNT_ID_REGEX = /^\/owner\/accounts\/([^/]+)$/;
const ACCOUNT_CHATS_REGEX = /^\/owner\/accounts\/([^/]+)\/chats$/;
const ACCOUNT_LINK_REGEX = /^\/owner\/accounts\/([^/]+)\/link$/;
const ACCOUNT_UNLINK_REGEX = /^\/owner\/accounts\/([^/]+)\/unlink$/;
const ACCOUNT_IDENTITY_REGEX = /^\/owner\/accounts\/([^/]+)\/identity$/;
const ALIAS_ID_REGEX = /^\/owner\/aliases\/([^/]+)$/;
const POLICY_ACCOUNT_REGEX = /^\/owner\/policies\/([^/]+)$/;
const MANDATE_RENEW_REGEX = /^\/owner\/mandates\/([^/]+)\/renew$/;
const MANDATE_REVOKE_REGEX = /^\/owner\/mandates\/([^/]+)\/revoke$/;
const TOKEN_REVOKE_REGEX = /^\/owner\/tokens\/([^/]+)\/revoke$/;
const OUTBOX_APPROVE_REGEX = /^\/owner\/outbox\/([^/]+)\/approve$/;
const OUTBOX_REJECT_REGEX = /^\/owner\/outbox\/([^/]+)\/reject$/;
const OUTBOX_RESOLVE_REGEX = /^\/owner\/outbox\/([^/]+)\/resolve$/;

/**
 * Owner Plane Unix domain socket server (`/run/wa-gateway/owner.sock`, mode `0600`).
 * Serves structured JSON responses and NDJSON server-push streams for `account link`.
 */
export class OwnerSocketServer {
  private readonly core: BrokerCore;
  public readonly socketPath: string;
  private readonly server: Server;

  public constructor(options: OwnerSocketServerOptions) {
    this.core = options.core;
    this.socketPath = path.resolve(options.socketPath ?? DEFAULT_OWNER_SOCKET_PATH);
    this.server = createServer((req, res) => {
      void this.handleRequest(req, res);
    });
  }

  public async start(): Promise<void> {
    const parentDir = path.dirname(this.socketPath);
    if (!existsSync(parentDir)) {
      mkdirSync(parentDir, { recursive: true, mode: 0o700 });
    }
    if (existsSync(this.socketPath)) {
      unlinkSync(this.socketPath);
    }

    await new Promise<void>((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(this.socketPath, () => {
        this.server.off('error', reject);
        // Restrict Unix socket strictly to owner UID (0600).
        chmodSync(this.socketPath, 0o600);
        resolve();
      });
    });
  }

  public async stop(): Promise<void> {
    if (this.server.listening) {
      await new Promise<void>((resolve) => {
        this.server.close(() => {
          resolve();
        });
        this.server.closeAllConnections();
      });
    }
    if (existsSync(this.socketPath)) {
      try {
        unlinkSync(this.socketPath);
      } catch {
        // Ignore if already removed.
      }
    }
  }

  public async handleHttpRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    return this.handleRequest(req, res);
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const method = (req.method ?? 'GET').toUpperCase();
      const url = new URL(req.url ?? '/', 'http://owner.local');
      const pathname = url.pathname;

      // GET /owner/health
      if (method === 'GET' && pathname === '/owner/health') {
        sendJson(res, 200, this.core.getHealth());
        return;
      }

      // POST /owner/init
      if (method === 'POST' && pathname === '/owner/init') {
        const body = OwnerInitBodySchema.parse(
          await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
        );
        const result = this.core.ownerInit({
          bootstrapSecret: body.bootstrapSecret,
          factor: body.factor,
        });
        sendJson(res, 200, result);
        return;
      }

      // POST /owner/stepup/challenge
      if (method === 'POST' && pathname === '/owner/stepup/challenge') {
        const body = OwnerChallengeBodySchema.parse(
          await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
        );
        const result = await this.core.ownerCreateStepUpChallenge({
          operation: body.operation,
          params: body.params,
          ...(body.mode !== undefined ? { mode: body.mode } : {}),
          ...(body.factorId !== undefined ? { factorId: body.factorId } : {}),
          ...(body.accountId !== undefined ? { accountId: body.accountId } : {}),
        });
        sendJson(res, 200, result);
        return;
      }

      // POST /owner/stepup/enroll
      if (method === 'POST' && pathname === '/owner/stepup/enroll') {
        const body = OwnerEnrollFactorBodySchema.parse(
          await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
        );
        const result = this.core.ownerEnrollStepUpFactor({
          factor: body.factor,
          ...(body.deactivateExisting !== undefined
            ? { deactivateExisting: body.deactivateExisting }
            : {}),
          stepUp: body.stepUp,
        });
        sendJson(res, 200, result);
        return;
      }

      // POST /owner/accounts
      if (method === 'POST' && pathname === '/owner/accounts') {
        const body = OwnerAccountAddBodySchema.parse(
          await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
        );
        const account = this.core.ownerAddAccount({
          id: body.id,
          ...(body.displayName !== undefined ? { displayName: body.displayName } : {}),
          ...(body.role !== undefined ? { role: body.role } : {}),
          ...(body.slotId !== undefined ? { slotId: body.slotId } : {}),
          ...(body.pnJid !== undefined ? { pnJid: body.pnJid } : {}),
          ...(body.lidJid !== undefined ? { lidJid: body.lidJid } : {}),
        });
        sendJson(res, 201, { account });
        return;
      }

      // GET /owner/accounts
      if (method === 'GET' && pathname === '/owner/accounts') {
        sendJson(res, 200, this.core.ownerListAccounts());
        return;
      }

      // PATCH /owner/accounts/:id
      if (method === 'PATCH') {
        const accountMatch = ACCOUNT_ID_REGEX.exec(pathname);
        if (accountMatch?.[1] !== undefined) {
          const accountId = decodeURIComponent(accountMatch[1]);
          const body = OwnerAccountUpdateBodySchema.parse(
            await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
          );
          const account = this.core.ownerUpdateAccount({
            accountId,
            ...(body.displayName !== undefined ? { displayName: body.displayName } : {}),
            ...(body.role !== undefined ? { role: body.role } : {}),
            stepUp: body.stepUp,
          });
          sendJson(res, 200, { account });
          return;
        }
      }

      // GET /owner/accounts/:id/chats
      if (method === 'GET') {
        const chatsMatch = ACCOUNT_CHATS_REGEX.exec(pathname);
        if (chatsMatch?.[1] !== undefined) {
          const accountId = decodeURIComponent(chatsMatch[1]);
          sendJson(res, 200, this.core.ownerListKnownChats(accountId));
          return;
        }
      }

      // POST /owner/groups
      if (method === 'POST' && pathname === '/owner/groups') {
        const body = OwnerGroupCreateBodySchema.parse(
          await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
        );
        const created = await this.core.ownerCreateGroup({
          accountId: body.accountId,
          subject: body.subject,
          ...(body.participants !== undefined ? { participants: body.participants } : {}),
          alias: body.alias,
          ...(body.displayName !== undefined ? { displayName: body.displayName } : {}),
          ...(body.allowlisted !== undefined ? { allowlisted: body.allowlisted } : {}),
          stepUp: body.stepUp,
        });
        sendJson(res, 201, created);
        return;
      }

      // POST /owner/chats/backfill
      if (method === 'POST' && pathname === '/owner/chats/backfill') {
        const body = OwnerChatBackfillBodySchema.parse(
          await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
        );
        const backfilled = await this.core.backfillChatHistory({
          accountId: body.accountId,
          alias: body.alias,
          ...(body.count !== undefined ? { count: body.count } : {}),
          stepUp: body.stepUp,
        });
        sendJson(res, 200, backfilled);
        return;
      }

      // PATCH /owner/accounts/:id/identity
      if (method === 'PATCH') {
        const idMatch = ACCOUNT_IDENTITY_REGEX.exec(pathname);
        if (idMatch?.[1] !== undefined) {
          const accountId = decodeURIComponent(idMatch[1]);
          const body = OwnerAccountIdentityBodySchema.parse(
            await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
          );
          const account = this.core.ownerSetAccountIdentity({
            accountId,
            ...(body.pnJid !== undefined ? { pnJid: body.pnJid } : {}),
            ...(body.lidJid !== undefined ? { lidJid: body.lidJid } : {}),
            ...(body.status !== undefined ? { status: body.status } : {}),
          });
          sendJson(res, 200, { account });
          return;
        }
      }

      // POST /owner/accounts/:id/link (supports NDJSON server-push streaming for QR & pairing code!)
      if (method === 'POST') {
        const linkMatch = ACCOUNT_LINK_REGEX.exec(pathname);
        if (linkMatch?.[1] !== undefined) {
          const accountId = decodeURIComponent(linkMatch[1]);
          const body = OwnerAccountLinkBodySchema.parse(
            await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
          );
          await this.handleAccountLink(req, res, accountId, body);
          return;
        }
      }

      // POST /owner/accounts/:id/unlink
      if (method === 'POST') {
        const unlinkMatch = ACCOUNT_UNLINK_REGEX.exec(pathname);
        if (unlinkMatch?.[1] !== undefined) {
          const accountId = decodeURIComponent(unlinkMatch[1]);
          const body = OwnerStepUpOnlyBodySchema.parse(
            await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES, true),
          );
          const result = await this.core.ownerUnlinkAccount({
            accountId,
            stepUp: body.stepUp,
          });
          sendJson(res, 200, result);
          return;
        }
      }

      // POST /owner/aliases
      if (method === 'POST' && pathname === '/owner/aliases') {
        const body = OwnerAliasAddBodySchema.parse(
          await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
        );
        const alias = this.core.ownerAddAlias({
          accountId: body.accountId,
          alias: body.alias,
          jid: body.jid,
          ...(body.altJids !== undefined ? { altJids: body.altJids } : {}),
          type: body.type,
          displayName: body.displayName,
          allowlisted: body.allowlisted ?? false,
          stepUp: body.stepUp,
        });
        sendJson(res, 201, { alias });
        return;
      }

      // GET /owner/aliases?accountId=...
      if (method === 'GET' && pathname === '/owner/aliases') {
        const accountId = url.searchParams.get('accountId') ?? '';
        if (accountId.length === 0) {
          throw new GatewayError('ERR_VALIDATION', 'Missing required query parameter accountId');
        }
        sendJson(res, 200, { accountId, aliases: this.core.ownerListAliases(accountId) });
        return;
      }

      // PATCH /owner/aliases/:id
      if (method === 'PATCH') {
        const aliasMatch = ALIAS_ID_REGEX.exec(pathname);
        if (aliasMatch?.[1] !== undefined) {
          const aliasId = decodeURIComponent(aliasMatch[1]);
          const body = OwnerAliasUpdateBodySchema.parse(
            await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
          );
          const alias = this.core.ownerUpdateAlias({
            aliasId,
            ...(body.alias !== undefined ? { alias: body.alias } : {}),
            ...(body.jid !== undefined ? { jid: body.jid } : {}),
            ...(body.altJids !== undefined ? { altJids: body.altJids } : {}),
            ...(body.type !== undefined ? { type: body.type } : {}),
            ...(body.displayName !== undefined ? { displayName: body.displayName } : {}),
            ...(body.allowlisted !== undefined ? { allowlisted: body.allowlisted } : {}),
            stepUp: body.stepUp,
          });
          sendJson(res, 200, { alias });
          return;
        }
      }

      // DELETE /owner/aliases/:id
      if (method === 'DELETE') {
        const aliasMatch = ALIAS_ID_REGEX.exec(pathname);
        if (aliasMatch?.[1] !== undefined) {
          const aliasId = decodeURIComponent(aliasMatch[1]);
          const body = OwnerStepUpOnlyBodySchema.parse(
            await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES, true),
          );
          sendJson(res, 200, this.core.ownerRemoveAlias({ aliasId, stepUp: body.stepUp }));
          return;
        }
      }

      // PUT /owner/policies/:accountId
      if (method === 'PUT') {
        const polMatch = POLICY_ACCOUNT_REGEX.exec(pathname);
        if (polMatch?.[1] !== undefined) {
          const accountId = decodeURIComponent(polMatch[1]);
          const body = OwnerPolicySetBodySchema.parse(
            await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
          );
          const policy = this.core.ownerSetPolicy({
            accountId,
            ...(body.aliasId !== undefined ? { aliasId: body.aliasId } : {}),
            profiles: body.profiles,
            ...(body.approvalDefault !== undefined ? { approvalDefault: body.approvalDefault } : {}),
            ...(body.quotas !== undefined ? { quotas: body.quotas } : {}),
            stepUp: body.stepUp,
          });
          sendJson(res, 200, { policy });
          return;
        }
      }

      // GET /owner/policies/:accountId
      if (method === 'GET') {
        const polMatch = POLICY_ACCOUNT_REGEX.exec(pathname);
        if (polMatch?.[1] !== undefined) {
          const accountId = decodeURIComponent(polMatch[1]);
          sendJson(res, 200, this.core.ownerGetPolicy(accountId));
          return;
        }
      }

      // POST /owner/mandates
      if (method === 'POST' && pathname === '/owner/mandates') {
        const body = OwnerMandateCreateBodySchema.parse(
          await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
        );
        const result = this.core.ownerCreateMandateWithPolicy({
          accountId: body.accountId,
          tokenIds: body.tokenIds,
          aliasIds: body.aliasIds,
          actions: body.actions,
          budgetTotal: body.budgetTotal,
          expiresAt: body.expiresAt,
          ...(body.approvalMode !== undefined ? { approvalMode: body.approvalMode } : {}),
          ...(body.rateLimit !== undefined ? { rateLimit: body.rateLimit } : {}),
          ...(body.allowMultiAliasPersonal !== undefined
            ? { allowMultiAliasPersonal: body.allowMultiAliasPersonal }
            : {}),
          ...(body.allowUnthrottledPersonal !== undefined
            ? { allowUnthrottledPersonal: body.allowUnthrottledPersonal }
            : {}),
          stepUp: body.stepUp,
        });
        sendJson(res, 201, {
          mandate: result.mandate,
          ...(result.warnings.length > 0 ? { warnings: result.warnings } : {}),
        });
        return;
      }

      // GET /owner/mandates?accountId=...&includeInactive=...&expiringWithinDays=...
      if (method === 'GET' && pathname === '/owner/mandates') {
        const accountId = url.searchParams.get('accountId') ?? '';
        if (accountId.length === 0) {
          throw new GatewayError('ERR_VALIDATION', 'Missing required query parameter accountId');
        }
        const includeInactive = url.searchParams.get('includeInactive') !== 'false';
        let expiringWithinDays: number | undefined;
        if (url.searchParams.has('expiringWithinDays')) {
          const raw = url.searchParams.get('expiringWithinDays') ?? '';
          const parsed = Number(raw);
          if (raw.trim().length === 0 || !Number.isFinite(parsed) || parsed <= 0) {
            throw new GatewayError(
              'ERR_VALIDATION',
              "Query parameter 'expiringWithinDays' must be a positive number",
              { field: 'expiringWithinDays' },
            );
          }
          expiringWithinDays = parsed;
        }
        sendJson(res, 200, {
          accountId,
          mandates: this.core.ownerListMandates(accountId, {
            includeInactive,
            ...(expiringWithinDays !== undefined ? { expiringWithinDays } : {}),
          }),
        });
        return;
      }

      // POST /owner/mandates/:id/renew
      if (method === 'POST') {
        const renewMatch = MANDATE_RENEW_REGEX.exec(pathname);
        if (renewMatch?.[1] !== undefined) {
          const previousMandateId = decodeURIComponent(renewMatch[1]);
          const body = OwnerMandateRenewBodySchema.parse(
            await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
          );
          const result = this.core.ownerRenewMandateWithPolicy({
            previousMandateId,
            ...(body.tokenIds !== undefined ? { tokenIds: body.tokenIds } : {}),
            ...(body.aliasIds !== undefined ? { aliasIds: body.aliasIds } : {}),
            ...(body.actions !== undefined ? { actions: body.actions } : {}),
            ...(body.budgetTotal !== undefined ? { budgetTotal: body.budgetTotal } : {}),
            expiresAt: body.expiresAt,
            ...(body.approvalMode !== undefined ? { approvalMode: body.approvalMode } : {}),
            ...(body.rateLimit !== undefined ? { rateLimit: body.rateLimit } : {}),
            ...(body.clearRateLimit !== undefined ? { clearRateLimit: body.clearRateLimit } : {}),
            ...(body.revokePrevious !== undefined ? { revokePrevious: body.revokePrevious } : {}),
            ...(body.allowMultiAliasPersonal !== undefined
              ? { allowMultiAliasPersonal: body.allowMultiAliasPersonal }
              : {}),
            ...(body.allowUnthrottledPersonal !== undefined
              ? { allowUnthrottledPersonal: body.allowUnthrottledPersonal }
              : {}),
            stepUp: body.stepUp,
          });
          sendJson(res, 201, {
            mandate: result.mandate,
            ...(result.warnings.length > 0 ? { warnings: result.warnings } : {}),
          });
          return;
        }
      }

      // POST /owner/mandates/:id/revoke
      if (method === 'POST') {
        const revokeMatch = MANDATE_REVOKE_REGEX.exec(pathname);
        if (revokeMatch?.[1] !== undefined) {
          const mandateId = decodeURIComponent(revokeMatch[1]);
          const mandate = this.core.ownerRevokeMandate(mandateId);
          sendJson(res, 200, { mandate });
          return;
        }
      }

      // POST /owner/tokens
      if (method === 'POST' && pathname === '/owner/tokens') {
        const body = OwnerTokenIssueBodySchema.parse(
          await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
        );
        const issued = this.core.ownerIssueToken({
          name: body.name,
          accountIds: body.accountIds,
          scopes: body.scopes,
          ...(body.expiresAt !== undefined ? { expiresAt: body.expiresAt } : {}),
          ...(body.readAliasIds !== undefined ? { readAliasIds: body.readAliasIds } : {}),
          ...(body.identityAliasIds !== undefined
            ? { identityAliasIds: body.identityAliasIds }
            : {}),
          ...(body.replacesTokenId !== undefined
            ? { replacesTokenId: body.replacesTokenId }
            : {}),
          stepUp: body.stepUp,
        });
        sendJson(res, 201, issued);
        return;
      }

      // GET /owner/tokens
      if (method === 'GET' && pathname === '/owner/tokens') {
        sendJson(res, 200, { tokens: this.core.ownerListTokens() });
        return;
      }

      // POST /owner/tokens/:id/revoke
      if (method === 'POST') {
        const revMatch = TOKEN_REVOKE_REGEX.exec(pathname);
        if (revMatch?.[1] !== undefined) {
          const tokenId = decodeURIComponent(revMatch[1]);
          sendJson(res, 200, { token: this.core.ownerRevokeToken(tokenId) });
          return;
        }
      }

      // GET /owner/outbox
      if (method === 'GET' && pathname === '/owner/outbox') {
        const accountId = url.searchParams.get('accountId') ?? undefined;
        const statusRaw = url.searchParams.get('status') ?? undefined;
        const status = statusRaw !== undefined ? OutboxStatusSchema.parse(statusRaw) : undefined;
        const limit = parsePositiveIntQuery(url.searchParams.get('limit'), 'limit');
        const items = this.core.ownerListOutbox({
          ...(accountId !== undefined ? { accountId } : {}),
          ...(status !== undefined ? { status } : {}),
          ...(limit !== undefined ? { limit } : {}),
        });
        sendJson(res, 200, { items });
        return;
      }

      // POST /owner/outbox/:id/approve
      if (method === 'POST') {
        const appMatch = OUTBOX_APPROVE_REGEX.exec(pathname);
        if (appMatch?.[1] !== undefined) {
          const outboxId = decodeURIComponent(appMatch[1]);
          const body = OwnerStepUpOnlyBodySchema.parse(
            await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES, true),
          );
          const item = this.core.ownerApproveOutbox({ outboxId, stepUp: body.stepUp });
          sendJson(res, 200, { item });
          return;
        }
      }

      // POST /owner/outbox/:id/reject
      if (method === 'POST') {
        const rejMatch = OUTBOX_REJECT_REGEX.exec(pathname);
        if (rejMatch?.[1] !== undefined) {
          const outboxId = decodeURIComponent(rejMatch[1]);
          const item = this.core.ownerRejectOutbox(outboxId);
          sendJson(res, 200, { item });
          return;
        }
      }

      // POST /owner/outbox/:id/resolve
      if (method === 'POST') {
        const resMatch = OUTBOX_RESOLVE_REGEX.exec(pathname);
        if (resMatch?.[1] !== undefined) {
          const outboxId = decodeURIComponent(resMatch[1]);
          const body = OwnerOutboxResolveBodySchema.parse(
            await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
          );
          const item = this.core.ownerResolveOutbox({
            outboxId,
            status: body.status,
            stepUp: body.stepUp,
          });
          sendJson(res, 200, { item });
          return;
        }
      }

      // POST /owner/media/stage
      if (method === 'POST' && pathname === '/owner/media/stage') {
        const body = OwnerMediaStageBodySchema.parse(
          await readJsonBody(req, MAX_OWNER_MEDIA_BODY_BYTES),
        );
        const staged = this.core.ownerStageMedia({
          accountId: body.accountId,
          mimeType: body.mimeType,
          fileName: body.fileName,
          contentBase64: body.contentBase64,
          ...(body.tokenId !== undefined ? { tokenId: body.tokenId } : {}),
          stepUp: body.stepUp,
        });
        sendJson(res, 201, staged);
        return;
      }

      // GET /owner/audit
      if (method === 'GET' && pathname === '/owner/audit') {
        const accountId = url.searchParams.get('accountId') ?? undefined;
        const eventType = url.searchParams.get('eventType') ?? undefined;
        const severityRaw = url.searchParams.get('severity') ?? undefined;
        const severity =
          severityRaw !== undefined ? AuditSeveritySchema.parse(severityRaw) : undefined;
        const afterSeq = parsePositiveIntQuery(url.searchParams.get('afterSeq'), 'afterSeq');
        const limit = parsePositiveIntQuery(url.searchParams.get('limit'), 'limit');
        const events = this.core.ownerListAudit({
          ...(accountId !== undefined ? { accountId } : {}),
          ...(eventType !== undefined ? { eventType } : {}),
          ...(severity !== undefined ? { severity } : {}),
          ...(afterSeq !== undefined ? { afterSeq } : {}),
          ...(limit !== undefined ? { limit } : {}),
        });
        sendJson(res, 200, { events });
        return;
      }

      // GET /owner/audit/export
      if (method === 'GET' && pathname === '/owner/audit/export') {
        const afterSeq = parsePositiveIntQuery(url.searchParams.get('afterSeq'), 'afterSeq') ?? 0;
        const events = this.core.ownerExportAudit(afterSeq);
        sendJson(res, 200, { events });
        return;
      }

      // POST /owner/backup
      if (method === 'POST' && pathname === '/owner/backup') {
        const body = OwnerBackupBodySchema.parse(
          await readJsonBody(req, MAX_OWNER_CONTROL_BODY_BYTES),
        );
        const result = this.core.ownerBackup({
          filename: body.filename,
          stepUp: body.stepUp,
        });
        sendJson(res, 201, { backup: result });
        return;
      }

      throw new GatewayError('ERR_NOT_FOUND', `Unknown owner endpoint '${method} ${pathname}'`);
    } catch (err) {
      sendErrorResponse(res, err);
    }
  }

  private async handleAccountLink(
    req: IncomingMessage,
    res: ServerResponse,
    accountId: string,
    body: z.infer<typeof OwnerAccountLinkBodySchema>,
  ): Promise<void> {
    const acceptHeader = typeof req.headers.accept === 'string' ? req.headers.accept.toLowerCase() : '';
    const useSse = acceptHeader.includes('text/event-stream');
    const formatStreamEvent = (ev: AccountLinkStreamEvent): string =>
      useSse ? `event: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n` : `${JSON.stringify(ev)}\n`;
    const streamHeaders: Record<string, string> = useSse
      ? {
          'content-type': 'text/event-stream; charset=utf-8',
          'cache-control': 'no-store',
          connection: 'keep-alive',
        }
      : {
          'content-type': 'application/x-ndjson; charset=utf-8',
          'cache-control': 'no-store',
        };

    if (body.mode === 'pairing_code') {
      const result = await this.core.ownerStartAccountLink({
        accountId,
        mode: 'pairing_code',
        ...(body.phoneNumberE164 !== undefined ? { phoneNumberE164: body.phoneNumberE164 } : {}),
        stepUp: body.stepUp,
      });
      if (body.stream) {
        res.writeHead(200, streamHeaders);
        if (result.pairingCode !== undefined) {
          res.write(formatStreamEvent({ type: 'pairingCode', pairingCode: result.pairingCode }));
        }
        res.write(formatStreamEvent({ type: 'done' }));
        res.end();
        return;
      }
      sendJson(res, 200, result);
      return;
    }

    // QR streaming mode: subscribe BEFORE initiating `linkQr` RPC so no QR event is lost!
    const maxEvents = body.maxEvents ?? 1;
    const timeoutMs = body.timeoutMs ?? 60_000;
    const bufferedEvents: AccountLinkStreamEvent[] = [];
    let streamStarted = false;
    let emittedCount = 0;
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let resolveWait: (() => void) | null = null;

    const finishStream = (): void => {
      if (settled) {
        return;
      }
      settled = true;
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      unsubscribe();
      req.off('close', finishStream);
      if (streamStarted && !res.writableEnded) {
        res.write(formatStreamEvent({ type: 'done' }));
        res.end();
      }
      resolveWait?.();
    };

    const writeEvent = (ev: AccountLinkStreamEvent): void => {
      if (settled || res.writableEnded) {
        return;
      }
      if (!streamStarted) {
        bufferedEvents.push(ev);
        return;
      }
      res.write(formatStreamEvent(ev));
      if (ev.type === 'qr' || ev.type === 'pairingCode') {
        emittedCount += 1;
        if (emittedCount >= maxEvents) {
          finishStream();
        }
      } else {
        finishStream();
      }
    };

    const unsubscribe = this.core.subscribeAccountLinkEvents(accountId, writeEvent);

    try {
      await this.core.ownerStartAccountLink({
        accountId,
        mode: 'qr',
        stepUp: body.stepUp,
      });
    } catch (err) {
      unsubscribe();
      throw err;
    }

    // Step-up & slot checks passed; switch to NDJSON/SSE server-push stream.
    streamStarted = true;
    res.writeHead(200, streamHeaders);

    req.on('close', finishStream);
    timer = setTimeout(finishStream, timeoutMs);

    for (const buffered of bufferedEvents) {
      writeEvent(buffered);
    }

    const isSettled = (): boolean => settled;
    if (!isSettled()) {
      await new Promise<void>((resolve) => {
        resolveWait = resolve;
      });
    }
  }
}
