import { afterEach, describe, expect, it } from 'vitest';
import { AccountDownAlerter } from '../src/account-down-alerter.js';
import { buildBrokerOptionsFromEnv } from '../src/main.js';
import { createTestBroker, type TestBrokerHarness } from './helpers.js';

describe('account-down alerter', () => {
  const harnesses: TestBrokerHarness[] = [];

  async function setup(
    overrides?: Parameters<typeof createTestBroker>[0],
  ): Promise<TestBrokerHarness> {
    const h = await createTestBroker(overrides);
    harnesses.push(h);
    return h;
  }

  afterEach(async () => {
    while (harnesses.length > 0) {
      const h = harnesses.pop();
      if (h !== undefined) {
        await h.cleanup();
      }
    }
  });

  it('does nothing when not configured', async () => {
    const h = await setup();
    const slot1 = await h.connectSlot('slot-1');

    h.broker.store.accounts.create({
      id: 'acct-a',
      displayName: 'A',
      slotId: 'slot-1',
      status: 'disconnected',
      pnJid: '15550001111@s.whatsapp.net',
      linkedAt: '2026-01-01T00:00:00.000Z',
    });

    const alerter = new AccountDownAlerter({
      store: h.broker.store,
      slotRpc: h.broker.slotRpc,
      logger: h.broker.logger,
      alertAccountId: '',
      thresholdMs: 1,
      now: () => Date.parse('2026-01-01T01:00:00.000Z'),
    });

    await alerter.check();

    expect(slot1.sentTexts).toHaveLength(0);
    expect(h.broker.store.outbox.list()).toHaveLength(0);
  });

  it('alerts once after threshold, records audit, and does not repeat or create outbox rows', async () => {
    const h = await setup();
    const slot1 = await h.connectSlot('slot-1');
    const slot2 = await h.connectSlot('slot-2');

    h.broker.store.accounts.create({
      id: 'acct-a',
      displayName: 'Cuenta A',
      slotId: 'slot-1',
      status: 'disconnected',
      pnJid: '15550001111@s.whatsapp.net',
      linkedAt: '2026-01-01T00:00:00.000Z',
      now: '2026-01-01T00:00:00.000Z',
    });
    h.broker.store.accounts.update('acct-a', {
      disconnectReason: 'stream_error',
      now: '2026-01-01T00:00:00.000Z',
    });
    h.broker.store.accounts.create({
      id: 'acct-b',
      displayName: 'Alert',
      slotId: 'slot-2',
      status: 'connected',
      pnJid: '15550002222@s.whatsapp.net',
      lidJid: '20002222@lid',
      linkedAt: '2026-01-01T00:00:00.000Z',
      now: '2026-01-01T00:00:00.000Z',
    });

    let nowMs = Date.parse('2026-01-01T00:09:59.000Z');
    const alerter = new AccountDownAlerter({
      store: h.broker.store,
      slotRpc: h.broker.slotRpc,
      logger: h.broker.logger,
      alertAccountId: 'acct-b',
      thresholdMs: 600_000,
      now: () => nowMs,
    });

    await alerter.check();
    expect(slot2.sentTexts).toHaveLength(0);

    nowMs = Date.parse('2026-01-01T00:10:00.000Z');
    await alerter.check();

    expect(slot2.sentTexts).toHaveLength(1);
    const sent = slot2.sentTexts[0];
    expect(sent?.recipientJid).toBe('15550002222@s.whatsapp.net');
    expect(sent?.outboxId).toMatch(/^owner_alert_/);
    expect(sent?.text).toContain('acct-a');
    expect(sent?.text).toContain('Cuenta A');
    expect(sent?.text).toContain('2026-01-01T00:00:00.000Z');
    expect(sent?.text).toContain('stream_error');
    expect(slot1.sentTexts).toHaveLength(0);

    await alerter.check();
    expect(slot2.sentTexts).toHaveLength(1);

    const audits = h.broker.store.audit.list({ eventType: 'owner_alert_sent' });
    expect(audits).toHaveLength(1);
    expect(audits[0]?.accountId).toBe('acct-a');
    expect(audits[0]?.actorType).toBe('broker');
    expect(audits[0]?.severity).toBe('info');
    expect(audits[0]?.metadata).toMatchObject({
      kind: 'account_down',
      status: 'disconnected',
      disconnectReason: 'stream_error',
    });
    expect(JSON.stringify(audits[0]?.metadata)).not.toContain('El gateway sigue reintentando');

    expect(h.broker.store.outbox.list()).toHaveLength(0);
  });

  it('sends one recovery text after reconnect and then stays quiet', async () => {
    const h = await setup();
    await h.connectSlot('slot-1');
    const slot2 = await h.connectSlot('slot-2');

    h.broker.store.accounts.create({
      id: 'acct-a',
      displayName: 'Cuenta A',
      slotId: 'slot-1',
      status: 'disconnected',
      pnJid: '15550001111@s.whatsapp.net',
      linkedAt: '2026-01-01T00:00:00.000Z',
      now: '2026-01-01T00:00:00.000Z',
    });
    h.broker.store.accounts.update('acct-a', {
      disconnectReason: 'restart_required',
      now: '2026-01-01T00:00:00.000Z',
    });
    h.broker.store.accounts.create({
      id: 'acct-b',
      displayName: 'Alert',
      slotId: 'slot-2',
      status: 'connected',
      pnJid: '15550002222@s.whatsapp.net',
      linkedAt: '2026-01-01T00:00:00.000Z',
      now: '2026-01-01T00:00:00.000Z',
    });

    let nowMs = Date.parse('2026-01-01T00:10:00.000Z');
    const alerter = new AccountDownAlerter({
      store: h.broker.store,
      slotRpc: h.broker.slotRpc,
      logger: h.broker.logger,
      alertAccountId: 'acct-b',
      thresholdMs: 600_000,
      now: () => nowMs,
    });

    await alerter.check();
    expect(slot2.sentTexts).toHaveLength(1);

    h.broker.store.accounts.update('acct-a', {
      status: 'connected',
      disconnectReason: null,
      now: '2026-01-01T00:12:00.000Z',
    });
    nowMs = Date.parse('2026-01-01T00:12:00.000Z');
    await alerter.check();

    expect(slot2.sentTexts).toHaveLength(2);
    expect(slot2.sentTexts[1]?.text).toContain('volvió a conectarse');
    expect(slot2.sentTexts[1]?.text).toContain('acct-a');

    await alerter.check();
    expect(slot2.sentTexts).toHaveLength(2);

    const audits = h.broker.store.audit.list({ eventType: 'owner_alert_sent' });
    expect(audits).toHaveLength(2);
    expect(audits[1]?.metadata).toMatchObject({ kind: 'account_recovered' });
  });

  it('sends no recovery text when an alerted account becomes unbound', async () => {
    const h = await setup();
    await h.connectSlot('slot-1');
    const slot2 = await h.connectSlot('slot-2');

    h.broker.store.accounts.create({
      id: 'acct-a',
      displayName: 'Cuenta A',
      slotId: 'slot-1',
      status: 'disconnected',
      pnJid: '15550001111@s.whatsapp.net',
      linkedAt: '2026-01-01T00:00:00.000Z',
      now: '2026-01-01T00:00:00.000Z',
    });
    h.broker.store.accounts.create({
      id: 'acct-b',
      displayName: 'Alert',
      slotId: 'slot-2',
      status: 'connected',
      pnJid: '15550002222@s.whatsapp.net',
      linkedAt: '2026-01-01T00:00:00.000Z',
      now: '2026-01-01T00:00:00.000Z',
    });

    let nowMs = Date.parse('2026-01-01T00:10:00.000Z');
    const alerter = new AccountDownAlerter({
      store: h.broker.store,
      slotRpc: h.broker.slotRpc,
      logger: h.broker.logger,
      alertAccountId: 'acct-b',
      thresholdMs: 600_000,
      now: () => nowMs,
    });

    await alerter.check();
    expect(slot2.sentTexts).toHaveLength(1);

    h.broker.store.accounts.update('acct-a', {
      status: 'unbound',
      now: '2026-01-01T00:12:00.000Z',
    });
    nowMs = Date.parse('2026-01-01T00:12:00.000Z');
    await alerter.check();
    await alerter.check();

    expect(slot2.sentTexts).toHaveLength(1);
    expect(h.broker.store.audit.list({ eventType: 'owner_alert_sent' })).toHaveLength(1);
  });

  it('alerts on the first check after a restart, using the stored updatedAt as down-since', async () => {
    const h = await setup();
    await h.connectSlot('slot-1');
    const slot2 = await h.connectSlot('slot-2');

    h.broker.store.accounts.create({
      id: 'acct-a',
      displayName: 'Cuenta A',
      slotId: 'slot-1',
      status: 'disconnected',
      pnJid: '15550001111@s.whatsapp.net',
      linkedAt: '2026-01-01T00:00:00.000Z',
      now: '2026-01-01T00:00:00.000Z',
    });
    h.broker.store.accounts.create({
      id: 'acct-b',
      displayName: 'Alert',
      slotId: 'slot-2',
      status: 'connected',
      pnJid: '15550002222@s.whatsapp.net',
      linkedAt: '2026-01-01T00:00:00.000Z',
      now: '2026-01-01T00:00:00.000Z',
    });

    const alerter = new AccountDownAlerter({
      store: h.broker.store,
      slotRpc: h.broker.slotRpc,
      logger: h.broker.logger,
      alertAccountId: 'acct-b',
      thresholdMs: 600_000,
      now: () => Date.parse('2026-01-01T02:00:00.000Z'),
    });

    await alerter.check();

    expect(slot2.sentTexts).toHaveLength(1);
    expect(slot2.sentTexts[0]?.text).toContain('2026-01-01T00:00:00.000Z');
    expect(slot2.sentTexts[0]?.text).toContain('120 min');
  });

  it('sends nothing when the account recovers before the threshold', async () => {
    const h = await setup();
    await h.connectSlot('slot-1');
    const slot2 = await h.connectSlot('slot-2');

    h.broker.store.accounts.create({
      id: 'acct-a',
      displayName: 'Cuenta A',
      slotId: 'slot-1',
      status: 'disconnected',
      pnJid: '15550001111@s.whatsapp.net',
      linkedAt: '2026-01-01T00:00:00.000Z',
      now: '2026-01-01T00:00:00.000Z',
    });
    h.broker.store.accounts.create({
      id: 'acct-b',
      displayName: 'Alert',
      slotId: 'slot-2',
      status: 'connected',
      pnJid: '15550002222@s.whatsapp.net',
      linkedAt: '2026-01-01T00:00:00.000Z',
      now: '2026-01-01T00:00:00.000Z',
    });

    let nowMs = Date.parse('2026-01-01T00:05:00.000Z');
    const alerter = new AccountDownAlerter({
      store: h.broker.store,
      slotRpc: h.broker.slotRpc,
      logger: h.broker.logger,
      alertAccountId: 'acct-b',
      thresholdMs: 600_000,
      now: () => nowMs,
    });

    await alerter.check();
    h.broker.store.accounts.update('acct-a', {
      status: 'connected',
      disconnectReason: null,
      now: '2026-01-01T00:05:30.000Z',
    });
    nowMs = Date.parse('2026-01-01T00:10:30.000Z');
    await alerter.check();

    expect(slot2.sentTexts).toHaveLength(0);
    expect(h.broker.store.audit.list({ eventType: 'owner_alert_sent' })).toHaveLength(0);
  });

  it('does not alert about the alert account itself', async () => {
    const h = await setup();
    const slot2 = await h.connectSlot('slot-2');

    h.broker.store.accounts.create({
      id: 'acct-b',
      displayName: 'Alert',
      slotId: 'slot-2',
      status: 'disconnected',
      pnJid: '15550002222@s.whatsapp.net',
      linkedAt: '2026-01-01T00:00:00.000Z',
      now: '2026-01-01T00:00:00.000Z',
    });

    const alerter = new AccountDownAlerter({
      store: h.broker.store,
      slotRpc: h.broker.slotRpc,
      logger: h.broker.logger,
      alertAccountId: 'acct-b',
      thresholdMs: 60_000,
      now: () => Date.parse('2026-01-01T01:00:00.000Z'),
    });

    await expect(alerter.check()).resolves.toBeUndefined();
    expect(slot2.sentTexts).toHaveLength(0);
  });

  it('retries when the alert account slot is offline and sends once it comes back', async () => {
    const h = await setup();
    await h.connectSlot('slot-1');
    const slot2 = await h.connectSlot('slot-2');

    h.broker.store.accounts.create({
      id: 'acct-a',
      displayName: 'Cuenta A',
      slotId: 'slot-1',
      status: 'disconnected',
      pnJid: '15550001111@s.whatsapp.net',
      linkedAt: '2026-01-01T00:00:00.000Z',
      now: '2026-01-01T00:00:00.000Z',
    });
    h.broker.store.accounts.update('acct-a', {
      disconnectReason: 'logged_out',
      now: '2026-01-01T00:00:00.000Z',
    });
    h.broker.store.accounts.create({
      id: 'acct-b',
      displayName: 'Alert',
      slotId: 'slot-2',
      status: 'connected',
      pnJid: '15550002222@s.whatsapp.net',
      linkedAt: '2026-01-01T00:00:00.000Z',
      now: '2026-01-01T00:00:00.000Z',
    });

    let nowMs = Date.parse('2026-01-01T00:10:00.000Z');
    const alerter = new AccountDownAlerter({
      store: h.broker.store,
      slotRpc: h.broker.slotRpc,
      logger: h.broker.logger,
      alertAccountId: 'acct-b',
      thresholdMs: 600_000,
      now: () => nowMs,
    });

    await slot2.close();
    await alerter.check();
    expect(h.broker.store.audit.list({ eventType: 'owner_alert_sent' })).toHaveLength(0);

    const slot2Again = await h.connectSlot('slot-2');
    nowMs = Date.parse('2026-01-01T00:11:00.000Z');
    await alerter.check();

    expect(slot2Again.sentTexts).toHaveLength(1);
    expect(slot2Again.sentTexts[0]?.text).toContain('acct-a');
  });
});

describe('buildBrokerOptionsFromEnv accountDownAlert', () => {
  it('omits accountDownAlert when unset or empty and parses when set', () => {
    expect(buildBrokerOptionsFromEnv({}).accountDownAlert).toBeUndefined();
    expect(
      buildBrokerOptionsFromEnv({ BROKER_ACCOUNT_DOWN_ALERT_ACCOUNT_ID: '   ' }).accountDownAlert,
    ).toBeUndefined();

    expect(
      buildBrokerOptionsFromEnv({
        BROKER_ACCOUNT_DOWN_ALERT_ACCOUNT_ID: 'acct_personal',
        BROKER_ACCOUNT_DOWN_ALERT_AFTER_MS: '120000',
      }).accountDownAlert,
    ).toEqual({ accountId: 'acct_personal', thresholdMs: 120000 });
  });

  it('rejects invalid threshold', () => {
    expect(() =>
      buildBrokerOptionsFromEnv({
        BROKER_ACCOUNT_DOWN_ALERT_ACCOUNT_ID: 'acct_personal',
        BROKER_ACCOUNT_DOWN_ALERT_AFTER_MS: 'nope',
      }),
    ).toThrow(/Invalid positive integer/);

    expect(() =>
      buildBrokerOptionsFromEnv({
        BROKER_ACCOUNT_DOWN_ALERT_ACCOUNT_ID: 'acct_personal',
        BROKER_ACCOUNT_DOWN_ALERT_AFTER_MS: '0',
      }),
    ).toThrow(/Invalid positive integer/);
  });
});
