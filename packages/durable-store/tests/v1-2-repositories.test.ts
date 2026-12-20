import {
  OwnerKnownChatSchema,
  isGatewayError,
  sanitizeMenuOptions,
  sanitizeUntrustedInboundFields,
  type AccountRole,
  type UntrustedMenuOptions,
} from '@wa-mcp-gateway/core-contracts';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { openDurableStore } from '../src/index.js';

const tempDirs: string[] = [];

function createTestStore() {
  const dir = mkdtempSync(path.join(tmpdir(), 'wa-ds-v12-'));
  tempDirs.push(dir);
  const dbPath = path.join(dir, 'broker.db');
  const blobsDir = path.join(dir, 'blobs');
  return { dir, dbPath, blobsDir, store: openDurableStore({ dbPath, blobsDir }) };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('V1.2 durable-store repositories (account role, menuOptions, known_chats, atomic group alias)', () => {
  it('persists account.role defaulting to bot, supports explicit personal role, and supports updateRole / update', () => {
    const { store } = createTestStore();
    try {
      const botAcc = store.accounts.create({
        id: 'acct_bot',
        displayName: 'Dedicated Bot',
        slotId: 'slot-1',
      });
      expect(botAcc.role).toBe('bot');

      const personalAcc = store.accounts.create({
        id: 'acct_personal',
        displayName: 'Personal Phone',
        role: 'personal',
        slotId: 'slot-2',
      });
      expect(personalAcc.role).toBe('personal');

      // All read queries return role accurately.
      expect(store.accounts.getById('acct_bot')?.role).toBe('bot');
      expect(store.accounts.getBySlotId('slot-2')?.role).toBe('personal');
      expect(store.accounts.list().map((a) => [a.id, a.role])).toEqual([
        ['acct_bot', 'bot'],
        ['acct_personal', 'personal'],
      ]);

      // updateRole updates role cleanly.
      const promoted = store.accounts.updateRole('acct_bot', 'personal');
      expect(promoted.role).toBe('personal');
      expect(store.accounts.getById('acct_bot')?.role).toBe('personal');

      // update supports simultaneous displayName + role updates.
      const updated = store.accounts.update('acct_bot', {
        displayName: 'Renamed Bot',
        role: 'bot',
      });
      expect(updated.displayName).toBe('Renamed Bot');
      expect(updated.role).toBe('bot');

      // Invalid role rejected fail-closed with ERR_VALIDATION.
      for (const fn of [
        () =>
          store.accounts.create({
            id: 'acct_invalid',
            displayName: 'Invalid',
            role: 'superuser' as unknown as AccountRole,
          }),
        () =>
          store.accounts.updateRole('acct_bot', 'superuser' as unknown as AccountRole),
      ]) {
        try {
          fn();
          expect.unreachable('Expected ERR_VALIDATION for invalid role');
        } catch (err) {
          expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
        }
      }

      // updateRole on unknown account throws ERR_NOT_FOUND.
      try {
        store.accounts.updateRole('acct_missing', 'personal');
        expect.unreachable('Expected ERR_NOT_FOUND');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_NOT_FOUND').toBe(true);
      }
    } finally {
      store.close();
    }
  });

  it('persists and projects validated menuOptions on messages and preserves undefined when NULL', () => {
    const { store } = createTestStore();
    try {
      store.accounts.create({ id: 'acc_1', displayName: 'Bot' });
      const alias = store.aliases.create({
        id: 'als_telecom',
        accountId: 'acc_1',
        alias: 'telecom',
        jid: '15551112222@s.whatsapp.net',
        type: 'dm',
        displayName: 'Telecom Bot',
      });

      const plainOutcome = store.messages.append({
        accountId: 'acc_1',
        aliasId: alias.id,
        messageId: 'msg_plain_1',
        direction: 'inbound',
        timestamp: '2026-06-15T10:00:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'Hello' }),
      });
      expect(plainOutcome.record.menuOptions).toBeUndefined();
      expect('menuOptions' in plainOutcome.record).toBe(false);

      const rawMenu: UntrustedMenuOptions = {
        untrusted: true,
        menuKind: 'native_flow',
        options: [
          {
            id: 'opt_balance',
            label: { untrusted: true, value: 'Check\u202E Balance\u200B', truncated: false },
            description: { untrusted: true, value: 'View \u200Dcurrent balance', truncated: false },
          },
          {
            id: 'opt_support',
            label: { untrusted: true, value: 'Talk to Agent', truncated: false },
          },
        ],
        expiresAtHint: '2026-06-15T10:30:00.000Z',
        truncated: false,
      };

      const menuOutcome = store.messages.append({
        accountId: 'acc_1',
        aliasId: alias.id,
        messageId: 'msg_menu_1',
        direction: 'inbound',
        timestamp: '2026-06-15T10:01:00.000Z',
        fields: sanitizeUntrustedInboundFields({ text: 'Choose an option:' }),
        menuOptions: rawMenu,
      });

      const expectedSanitized = sanitizeMenuOptions(rawMenu);
      expect(expectedSanitized).toBeDefined();
      expect(menuOutcome.record.menuOptions).toEqual(expectedSanitized);
      expect(menuOutcome.record.menuOptions?.options[0]?.label.value).toBe('Check Balance');
      expect(menuOutcome.record.menuOptions?.options[0]?.description?.value).toBe(
        'View current balance',
      );

      // Read back via getByMessageId and list.
      const fetched = store.messages.getByMessageId('acc_1', 'msg_menu_1');
      expect(fetched?.menuOptions).toEqual(expectedSanitized);

      const listed = store.messages.list({ accountId: 'acc_1' });
      expect(listed.messages).toHaveLength(2);
      expect(listed.messages[0]?.menuOptions).toBeUndefined();
      expect(listed.messages[1]?.menuOptions).toEqual(expectedSanitized);

      // Invalid menuOptions (untrusted: false or empty options) fail closed.
      expect(() =>
        store.messages.append({
          accountId: 'acc_1',
          aliasId: alias.id,
          messageId: 'msg_bad_menu',
          direction: 'inbound',
          timestamp: '2026-06-15T10:02:00.000Z',
          fields: sanitizeUntrustedInboundFields({ text: 'Bad menu' }),
          menuOptions: {
            untrusted: false,
            menuKind: 'buttons',
            options: [],
            truncated: false,
          } as unknown as UntrustedMenuOptions,
        }),
      ).toThrow();
    } finally {
      store.close();
    }
  });

  it('normalizes known_chats, drops self-chat PN/LID JIDs, orders by last_activity_at DESC NULLS LAST, and joins alias_jid_index', () => {
    const { store } = createTestStore();
    try {
      store.accounts.create({
        id: 'acc_1',
        displayName: 'Primary',
        pnJid: '15550001111:1@s.whatsapp.net',
        lidJid: '11110000:2@lid',
      });

      const alice = store.aliases.create({
        id: 'als_alice',
        accountId: 'acc_1',
        alias: 'alice',
        jid: '15552223333@s.whatsapp.net',
        altJids: ['22223333@lid'],
        type: 'dm',
        displayName: 'Alice',
      });

      const res1 = store.knownChats.upsertBatch(
        'acc_1',
        [
          // Self-chat PN (with device suffix) -> MUST be dropped.
          {
            jid: '15550001111:9@S.WHATSAPP.NET',
            chatType: 'dm',
            displayName: 'Me PN',
            lastActivityAt: '2026-06-15T12:00:00.000Z',
          },
          // Self-chat LID (with device suffix) -> MUST be dropped.
          {
            jid: '11110000:4@lid',
            chatType: 'dm',
            displayName: 'Me LID',
            lastActivityAt: '2026-06-15T12:00:00.000Z',
          },
          // Extra self-chat passed explicitly -> MUST be dropped.
          {
            jid: '15559998888:3@s.whatsapp.net',
            chatType: 'dm',
            displayName: 'Explicit Self',
            lastActivityAt: '2026-06-15T12:00:00.000Z',
          },
          // Registered DM via alt LID JID (older activity).
          {
            jid: '22223333:5@LID',
            chatType: 'dm',
            displayName: 'Alice\u202E LID\u200B',
            lastActivityAt: '2026-06-15T09:00:00.000Z',
          },
          // Unregistered group (newest activity).
          {
            jid: '120363000111222@G.US',
            chatType: 'group',
            displayName: 'Household Savings',
            lastActivityAt: '2026-06-15T11:30:00.000Z',
          },
          // Unregistered DM with NULL lastActivityAt (updated earlier).
          {
            jid: '15554445555@s.whatsapp.net',
            chatType: 'dm',
            displayName: 'No Activity Earlier',
            lastActivityAt: null,
          },
        ],
        ['15559998888@s.whatsapp.net'],
        '2026-06-15T11:00:00.000Z',
      );
      expect(res1).toEqual({ upsertedCount: 3, skippedSelfChatCount: 3 });

      // Second batch updates Alice with NULL lastActivityAt (must preserve existing 09:00 activity!)
      // and adds another NULL-activity chat with a newer updated_at.
      store.knownChats.upsertBatch(
        'acc_1',
        [
          {
            jid: '22223333@lid',
            chatType: 'dm',
            displayName: 'Alice Updated',
            lastActivityAt: null,
          },
          {
            jid: '15556667777@s.whatsapp.net',
            chatType: 'dm',
            displayName: 'No Activity Newer',
            lastActivityAt: null,
          },
        ],
        undefined,
        '2026-06-15T11:05:00.000Z',
      );

      const chats = store.knownChats.listByAccount('acc_1');
      for (const item of chats) {
        expect(OwnerKnownChatSchema.parse(item)).toEqual(item);
      }

      // Strictly ordered: last_activity_at DESC NULLS LAST, updated_at DESC.
      expect(chats).toEqual([
        {
          jid: '120363000111222@g.us',
          type: 'group',
          displayName: 'Household Savings',
          lastActivityAt: '2026-06-15T11:30:00.000Z',
          updatedAt: '2026-06-15T11:00:00.000Z',
          registeredAliasId: null,
        },
        {
          jid: '22223333@lid',
          type: 'dm',
          displayName: 'Alice Updated',
          lastActivityAt: '2026-06-15T09:00:00.000Z',
          updatedAt: '2026-06-15T11:05:00.000Z',
          registeredAliasId: alice.id,
        },
        {
          jid: '15556667777@s.whatsapp.net',
          type: 'dm',
          displayName: 'No Activity Newer',
          lastActivityAt: null,
          updatedAt: '2026-06-15T11:05:00.000Z',
          registeredAliasId: null,
        },
        {
          jid: '15554445555@s.whatsapp.net',
          type: 'dm',
          displayName: 'No Activity Earlier',
          lastActivityAt: null,
          updatedAt: '2026-06-15T11:00:00.000Z',
          registeredAliasId: null,
        },
      ]);

      const groupJid = '120363000111222@g.us';
      store.knownChats.upsertBatch('acc_1', [
        { jid: groupJid, chatType: 'group', displayName: groupJid },
      ]);
      expect(store.knownChats.listByAccount('acc_1')[0]?.displayName).toBe('Household Savings');
      store.knownChats.upsertBatch('acc_1', [
        { jid: groupJid, chatType: 'group', displayName: 'Renamed' },
      ]);
      expect(store.knownChats.listByAccount('acc_1')[0]?.displayName).toBe('Renamed');

      // Passing extra selfJids to listByAccount also filters dynamically.
      const filtered = store.knownChats.listByAccount('acc_1', {
        pnJid: '15556667777:2@s.whatsapp.net',
      });
      expect(filtered.map((c) => c.jid)).not.toContain('15556667777@s.whatsapp.net');

      // Updating account self PN JID purges matching rows from known_chats table as well.
      store.accounts.update('acc_1', { pnJid: '15554445555@s.whatsapp.net' });
      expect(store.knownChats.listByAccount('acc_1').map((c) => c.jid)).not.toContain(
        '15554445555@s.whatsapp.net',
      );
    } finally {
      store.close();
    }
  });

  it('atomically registers created group alias across aliases, alias_jid_index, known_chats, and audit_events and rolls back completely on failure', () => {
    const { store } = createTestStore();
    try {
      store.accounts.create({
        id: 'acct_bot',
        displayName: 'Bot',
        pnJid: '15550001111@s.whatsapp.net',
        lidJid: '11110000@lid',
      });

      const createdAt = '2026-06-15T13:00:00.000Z';
      const result = store.registerCreatedGroupAlias({
        id: 'alias_savings_group',
        accountId: 'acct_bot',
        alias: 'household-savings',
        groupJid: '120363000555666@G.US',
        subject: 'Household Savings',
        allowlisted: true,
        participantJids: ['15550101001@s.whatsapp.net'],
        createdAt,
      });

      expect(result.alias).toMatchObject({
        id: 'alias_savings_group',
        accountId: 'acct_bot',
        alias: 'household-savings',
        type: 'group',
        jid: '120363000555666@g.us',
        displayName: 'Household Savings',
        allowlisted: true,
      });
      expect(result.auditEvent.eventType).toBe('group_created');
      expect(result.auditEvent.aliasId).toBe('alias_savings_group');
      expect(result.auditEvent.metadata).toMatchObject({
        alias: 'household-savings',
        groupJid: '120363000555666@g.us',
        participantCount: 1,
        allowlisted: true,
      });

      // Verify alias_jid_index and known_chats are populated and linked.
      expect(store.aliases.getByJid('acct_bot', '120363000555666@g.us')?.id).toBe(
        'alias_savings_group',
      );
      expect(store.knownChats.listByAccount('acct_bot')).toEqual([
        {
          jid: '120363000555666@g.us',
          type: 'group',
          displayName: 'Household Savings',
          lastActivityAt: createdAt,
          updatedAt: createdAt,
          registeredAliasId: 'alias_savings_group',
        },
      ]);

      // Reject non-@g.us JID cleanly.
      try {
        store.registerCreatedGroupAlias({
          accountId: 'acct_bot',
          alias: 'not-a-group',
          groupJid: '15551112222@s.whatsapp.net',
          subject: 'Invalid DM',
        });
        expect.unreachable('Expected ERR_VALIDATION for non-@g.us JID');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
      }

      // Duplicate alias name fails closed without leaving extra known_chats or audit rows.
      const auditCountBefore = store.audit.list({ accountId: 'acct_bot' }).length;
      try {
        store.registerCreatedGroupAlias({
          accountId: 'acct_bot',
          alias: 'household-savings',
          groupJid: '120363000777888@g.us',
          subject: 'Duplicate Alias Name',
        });
        expect.unreachable('Expected ERR_VALIDATION for duplicate alias name');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
      }
      expect(store.knownChats.listByAccount('acct_bot')).toHaveLength(1);
      expect(store.audit.list({ accountId: 'acct_bot' })).toHaveLength(auditCountBefore);

      // Atomicity proof: if audit append fails (forbidden key in auditMetadata),
      // aliases, alias_jid_index, AND known_chats ALL roll back completely!
      try {
        store.registerCreatedGroupAlias({
          accountId: 'acct_bot',
          alias: 'rolled-back-group',
          groupJid: '120363000888999@g.us',
          subject: 'Should Roll Back',
          auditMetadata: { secret: 'forbidden-secret-triggers-rollback' },
        });
        expect.unreachable('Expected ERR_VALIDATION from audit metadata guard');
      } catch (err) {
        expect(isGatewayError(err) && err.code === 'ERR_VALIDATION').toBe(true);
      }
      expect(store.aliases.getByName('acct_bot', 'rolled-back-group')).toBeNull();
      expect(store.aliases.getByJid('acct_bot', '120363000888999@g.us')).toBeNull();
      expect(store.knownChats.listByAccount('acct_bot').map((c) => c.jid)).not.toContain(
        '120363000888999@g.us',
      );
      expect(store.audit.list({ accountId: 'acct_bot' })).toHaveLength(auditCountBefore);
    } finally {
      store.close();
    }
  });

  it('persists and re-parses the optional positive directText indicator on stored messages', () => {
    const { store } = createTestStore();
    try {
      store.accounts.create({ id: 'acc_direct', displayName: 'Direct' });
      const alias = store.aliases.create({
        id: 'als_direct',
        accountId: 'acc_direct',
        alias: 'direct',
        jid: '15550001111@s.whatsapp.net',
        type: 'dm',
        displayName: 'Direct',
      });

      const directFields = {
        ...sanitizeUntrustedInboundFields({ text: 'Direct hello' }),
        directText: true as const,
      };
      const directOutcome = store.messages.append({
        accountId: 'acc_direct',
        aliasId: alias.id,
        messageId: 'msg_direct_1',
        direction: 'inbound',
        timestamp: '2026-12-20T10:00:00.000Z',
        fields: directFields,
      });
      expect(directOutcome.record.fields).toEqual(directFields);
      expect(directOutcome.record.fields.directText).toBe(true);
      expect(store.messages.getByMessageId('acc_direct', 'msg_direct_1')?.fields).toEqual(
        directFields,
      );
      const listedDirect = store.messages
        .list({ accountId: 'acc_direct' })
        .messages.find((message) => message.messageId === 'msg_direct_1');
      expect(listedDirect?.fields).toEqual(directFields);

      const missingFields = sanitizeUntrustedInboundFields({ text: 'No indicator' });
      store.messages.append({
        accountId: 'acc_direct',
        aliasId: alias.id,
        messageId: 'msg_missing_1',
        direction: 'inbound',
        timestamp: '2026-12-20T10:01:00.000Z',
        fields: missingFields,
      });
      const missing = store.messages.getByMessageId('acc_direct', 'msg_missing_1');
      expect(missing?.fields).toEqual(missingFields);
      expect('directText' in (missing?.fields ?? {})).toBe(false);

      expect(() =>
        store.messages.append({
          accountId: 'acc_direct',
          aliasId: alias.id,
          messageId: 'msg_bad_direct_1',
          direction: 'inbound',
          timestamp: '2026-12-20T10:02:00.000Z',
          fields: { ...missingFields, directText: false as unknown as true },
        }),
      ).toThrow();
      expect(store.messages.getByMessageId('acc_direct', 'msg_bad_direct_1')).toBeNull();
    } finally {
      store.close();
    }
  });
});
