import { createServer } from 'node:http';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { CONTENT_TYPES, resolveStaticFile } from './static.js';
import { authenticate, createTenant, tenantJobsDirectory, tenantWorkspacesDirectory } from './tenants.js';
import { createWorkspace, workspaceExists, resolveWorkspacePath } from './workspace.js';
import { storedWorkspaceUsage } from './fileStore.js';
import { createJobQueue, JOB_TYPES } from './jobs.js';
import { verifyReceipt } from '../breaklab/receipt.js';
import { loadSigningKey } from '../signing.js';
import { keyHistory } from '../keyHistory.js';
import { sampleReadinessReport, publicVerifyReport } from '../sampleReport.js';
import { buildAccountExport } from '../accountExport.js';
import { VERSION } from '../version.js';
import { publicCatalog, SELF_SERVE_PLANS, INTERVALS } from '../billing/plans.js';
import { entitlement, checkRepository, releaseRepository, applySubscriptionEvent, claimEvent, assertJobAllowed, readSubscription } from '../billing/entitlements.js';
import { checkoutProvider, providerByName } from '../billing/providers.js';
import { normalizeCountry, isBlockedCountry, grantsAccess } from '../billing/exportControl.js';
import { listTenantIds, loadTenant, deleteTenant } from './tenants.js';
import { clientAddress, createSignupLimiter, quotaFor, workspaceUsage, uploadBytes } from './abuseLimits.js';
import { safetyOptionsFromEnv } from './hosted-safety.js';
import { normalizeSettings, readSettings, writeSettings, listRuns, readRun, runMonitorOnce, runDueMonitors, defaultProbe, CADENCE_DAYS, MAX_MONITOR_ENDPOINTS } from '../monitor.js';

const MONITOR_TICK_MS = 30 * 60 * 1000; // scheduler wakes every 30 minutes; each account runs when its cadence is due
const MONITOR_MANUAL_GAP_MS = 5 * 60 * 1000; // at most one "run now" per account every 5 minutes

const MAX_BODY_BYTES = 68 * 1024 * 1024; // above the 64 MiB workspace cap, plus headroom for JSON overhead
const SIGNUP_NAME_MAX = 80;

function readRawBody(req, limit = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let bytes = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      bytes += chunk.length;
      if (bytes > limit) { reject(Object.assign(new Error('Request body too large.'), { statusCode: 413 })); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let bytes = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Request body too large.'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) { resolve({}); return; }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Request body must be valid JSON.'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function send(res, statusCode, body) {
  const payload = `${JSON.stringify(body, null, 2)}\n`;
  res.writeHead(statusCode, { 'content-type': 'application/json; charset=utf-8', 'content-length': Buffer.byteLength(payload) });
  res.end(payload);
}

class HttpError extends Error {
  constructor(statusCode, message) {
    super(message);
    this.statusCode = statusCode;
  }
}

/** Accept https production URLs and local http for mock/dev return after checkout. */
// QA 2026-11-18 F16: the buyer is sent back only to this service's own address (PQC_FORGE_PUBLIC_URL), the
// RootSystems site, or a local address (demo); any other https address (e.g. https://evil.example/steal) is ignored
// and the default is used.
function resolveReturnUrl(requested, billingEnv, requestOrigin = null) {
  const fallback = billingEnv.PQC_FORGE_PUBLIC_URL || '';
  if (typeof requested === 'string') {
    const trimmed = requested.trim();
    let u = null;
    try { u = /^[\s"'<>]*$/.test(trimmed) ? null : new URL(trimmed); } catch { u = null; }
    if (u && !/[\s"'<>]/.test(trimmed)) {
      let own = null;
      try { own = fallback ? new URL(fallback).origin : null; } catch { own = null; }
      let here = null;
      try { here = requestOrigin ? new URL(requestOrigin).origin : null; } catch { here = null; }
      if (u.protocol === 'https:' && (u.origin === own || u.origin === here || u.hostname === 'rootsystems.app')) return trimmed;
      if (u.protocol === 'http:' && /^(localhost|127\.0\.0\.1)$/i.test(u.hostname)) return trimmed;
    }
  }
  if (/^https:\/\//i.test(fallback) || /^http:\/\/(localhost|127\.0\.0\.1)/i.test(fallback)) return fallback;
  return 'https://rootsystems.app/pricing';
}

function mockSubscriptionEvent(tenantId, item, quantity) {
  const occurredAt = new Date().toISOString();
  if (item === 'report') {
    return { kind: 'report', credits: 1, provider: 'mock', providerRef: `mock_report_${Date.now()}`, occurredAt };
  }
  const [plan, interval] = item.split(':');
  return {
    kind: 'subscription',
    plan,
    interval,
    status: 'active',
    quantity,
    currentPeriodEnd: new Date(Date.now() + (interval === 'year' ? 365 : 30) * 864e5).toISOString(),
    provider: 'mock',
    providerRef: `mock_sub_${Date.now()}`,
    occurredAt
  };
}

/**
 * Create (but do not start) the PQC Forge API server.
 *
 * `apiHome` roots all tenant data (`<apiHome>/tenants/<tenantId>/...`);
 * every request is authenticated to exactly one tenant, and every
 * filesystem path a handler touches is resolved underneath that tenant's
 * own directory (see workspace.js) — there is no code path from an
 * authenticated request to another tenant's data or to an arbitrary host
 * path.
 */
export function createApiServer({ apiHome, signingKeyPath = null, globalConcurrency, tenantConcurrency, dockerConcurrency, handlers, safety, webDistPath = null, billingEnv = process.env, fetchImpl = globalThis.fetch, signupLimits = {}, monitorScheduler = false, monitorProbe = null, monitorTickMs = MONITOR_TICK_MS } = {}) {
  if (!apiHome) throw new Error('createApiServer requires apiHome.');
  const signupLimiter = createSignupLimiter(signupLimits);
  const resolveSigningKey = async () => (await loadSigningKey(signingKeyPath)).key;
  const exportTimes = new Map(); // AD-077: per-account export timestamps (rate limit 5/hour)
  // PF-05: TLS and certificate monitoring. The probe is the same passive handshake as the endpoint inventory.
  const probe = monitorProbe || defaultProbe(safety ?? safetyOptionsFromEnv());
  const isPaid = async (tenantId) => (await entitlement(apiHome, tenantId)).plan !== 'community';
  const manualRuns = new Map();
  const queue = createJobQueue({
    apiHome, resolveSigningKey,
    ...(globalConcurrency !== undefined ? { globalConcurrency } : {}),
    ...(tenantConcurrency !== undefined ? { tenantConcurrency } : {}),
    ...(dockerConcurrency !== undefined ? { dockerConcurrency } : {}),
    ...(handlers !== undefined ? { handlers } : {}),
    ...(safety !== undefined ? { safety } : {})
  });
  let reconciled = false;

  async function ensureReconciled() {
    if (reconciled) return;
    reconciled = true;
    await queue.reconcile(await listTenantIds(apiHome));
  }

  async function requireTenant(req) {
    const record = await authenticate(apiHome, req.headers.authorization);
    if (!record) throw new HttpError(401, 'Missing or invalid Authorization: Bearer <api key>.');
    return record;
  }

  const routes = [
    {
      method: 'GET', pattern: /^\/v1\/health$/, public: true,
      handler: async () => ({ status: 'ok', version: VERSION, ...queue.stats() })
    },
    {
      method: 'POST', pattern: /^\/v1\/signup$/, public: true, status: 201,
      handler: async (req, res, params, body) => {
        const name = typeof body.name === 'string' ? body.name.trim() : '';
        if (name.length < 2 || name.length > SIGNUP_NAME_MAX) {
          throw new HttpError(400, `Provide a name between 2 and ${SIGNUP_NAME_MAX} characters.`);
        }
        if (!/^[\p{L}\p{N} .'_&+-]+$/u.test(name)) {
          throw new HttpError(400, 'Name may only include letters, numbers, spaces, and .\'+_&-.');
        }
        const email = typeof body.email === 'string' ? body.email.trim().slice(0, 160) : '';
        if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          throw new HttpError(400, 'Email does not look valid.');
        }
        // Abuse limit (abuseLimits.js): per client address an hour, and for the whole server a day. QA 2026-11-18 F14:
        // taken only for a valid request, so someone who mistypes a few times is not locked out for an hour.
        const slot = signupLimiter.take(clientAddress(req));
        if (!slot.ok) {
          res.setHeader('Retry-After', String(slot.retryAfterSeconds));
          throw new HttpError(429, slot.reason === 'server' ? 'Too many new accounts today. Try again tomorrow, or contact RootSystems.' : 'Too many new accounts from this address. Try again in an hour.');
        }
        await fs.mkdir(apiHome, { recursive: true });
        const created = await createTenant(apiHome, { name, email: email || undefined });
        const ent = await entitlement(apiHome, created.tenantId);
        return {
          tenantId: created.tenantId,
          apiKey: created.apiKey,
          plan: ent.plan,
          message: 'Save this API key now — it is shown once. Only its hash is stored.'
        };
      }
    },
    {
      method: 'POST', pattern: /^\/v1\/workspaces$/,
      handler: async (req, res, params, body, tenant) => {
        if (!Array.isArray(body.files)) throw new HttpError(400, 'Body requires a files array: [{ path, content, encoding? }].');
        // Storage quota per account (abuseLimits.js), checked before anything is written.
        const quota = quotaFor((await entitlement(apiHome, tenant.tenantId)).plan);
        const onDisk = await workspaceUsage(tenantWorkspacesDirectory(apiHome, tenant.tenantId));
        // N-PF-06: after a restart the disk is empty but the stored uploads still count.
        const stored = await storedWorkspaceUsage(apiHome, tenantWorkspacesDirectory(apiHome, tenant.tenantId));
        const used = { workspaces: Math.max(onDisk.workspaces, stored.workspaces), bytes: Math.max(onDisk.bytes, stored.bytes) };
        if (used.workspaces >= quota.workspaces) throw new HttpError(413, 'Workspace limit reached: this account keeps at most ' + quota.workspaces + ' workspaces.');
        if (used.bytes + uploadBytes(body.files) > quota.bytes) throw new HttpError(413, 'Storage limit reached: this account may keep at most ' + Math.round(quota.bytes / 1048576) + ' MiB of uploaded files.');
        let result;
        try {
          result = await createWorkspace(apiHome, tenant.tenantId, body.files);
        } catch (error) {
          // QA 2026-11-18 F15: a file-system error (ENOENT, EINVAL, ...) carries the server's folder path in its message;
          // answer with a plain message instead. Our own validation messages (no error.code) are shown as they are.
          if (error && error.code) throw new HttpError(400, 'A file could not be saved (' + String(error.code).slice(0, 20) + '). Use plain file names: letters, numbers, spaces, and - _ . / only.');
          throw new HttpError(400, String(error.message).split(apiHome).join('<server>'));
        }
        return { workspaceId: result.workspaceId, files: result.files, totalBytes: result.totalBytes };
      }
    },
    {
      method: 'GET', pattern: /^\/v1\/workspaces\/([^/]+)$/,
      handler: async (req, res, [workspaceId], body, tenant) => {
        const exists = await workspaceExists(apiHome, tenant.tenantId, workspaceId);
        if (!exists) throw new HttpError(404, `No such workspace: ${workspaceId}`);
        return { workspaceId, exists: true };
      }
    },
    {
      method: 'POST', pattern: /^\/v1\/jobs$/, status: 202,
      handler: async (req, res, params, body, tenant) => {
        if (typeof body.type !== 'string') throw new HttpError(400, `Body requires a job type: one of ${JOB_TYPES.join(', ')}.`);
        // Live QA 2026-11-02 E2: an unknown type answered "needs Pro"; a missing workspace or a path that
        // escapes it only failed later inside the job. Checked here, before the plan check.
        if (!JOB_TYPES.includes(body.type)) throw new HttpError(400, `Unknown job type: ${String(body.type).slice(0, 60)}. Use one of: ${JOB_TYPES.join(', ')}.`);
        const jobParams = body.params ?? {};
        const ent = await entitlement(apiHome, tenant.tenantId);
        const gate = assertJobAllowed(ent, body.type, jobParams);
        if (!gate.allowed) throw new HttpError(402, gate.reason);
        if (jobParams.workspaceId !== undefined) {
          try { resolveWorkspacePath(apiHome, tenant.tenantId, jobParams.workspaceId, jobParams.relativePath); } catch (error) { throw new HttpError(400, error.message.replace(/: .*$/, '.')); }
          if (!(await workspaceExists(apiHome, tenant.tenantId, jobParams.workspaceId))) throw new HttpError(404, `No such workspace: ${jobParams.workspaceId}`);
        }
        try {
          return await queue.submit(tenant.tenantId, body.type, body.params ?? {});
        } catch (error) {
          throw new HttpError(400, error.message);
        }
      }
    },
    {
      method: 'GET', pattern: /^\/v1\/jobs$/,
      handler: async (req, res, params, body, tenant) => {
        const url = new URL(req.url, 'http://internal');
        return queue.listJobs(tenant.tenantId, {
          limit: url.searchParams.get('limit') ?? undefined,
          status: url.searchParams.get('status') ?? null,
          type: url.searchParams.get('type') ?? null
        });
      }
    },
    {
      method: 'GET', pattern: /^\/v1\/jobs\/([^/]+)$/,
      handler: async (req, res, [jobId], body, tenant) => {
        const record = await queue.getJob(tenant.tenantId, jobId);
        if (!record) throw new HttpError(404, `No such job: ${jobId}`);
        return record;
      }
    },
    {
      // A job's downloadable file (the readiness report as HTML or signed JSON), by exact name only.
      method: 'GET', pattern: /^\/v1\/jobs\/([^/]+)\/files\/([a-z0-9.-]+)$/,
      handler: async (req, res, [jobId, name], body, tenant) => {
        const file = await queue.getFile(tenant.tenantId, jobId, name);
        if (!file) throw new HttpError(404, 'No such file for this job.');
        res.writeHead(200, { 'content-type': file.contentType, 'content-disposition': `attachment; filename="${name}"`, 'cache-control': 'no-store' });
        res.end(file.body);
        return null;
      }
    },
    {
      method: 'GET', pattern: /^\/v1\/jobs\/([^/]+)\/result$/,
      handler: async (req, res, [jobId], body, tenant) => {
        const record = await queue.getJob(tenant.tenantId, jobId);
        if (!record) throw new HttpError(404, `No such job: ${jobId}`);
        if (record.status !== 'succeeded' && record.status !== 'failed') throw new HttpError(409, `Job is still ${record.status}; poll GET /v1/jobs/${jobId} until it reaches a terminal state.`);
        if (record.status === 'failed') throw new HttpError(422, record.error ?? 'Job failed.');
        const result = await queue.getResult(tenant.tenantId, jobId);
        if (!result) throw new HttpError(404, 'Job succeeded but its result is missing.');
        return result;
      }
    },
    // ---------- PF-05: TLS and certificate monitoring ----------
    {
      // Settings and the most recent runs (newest first, summaries only).
      method: 'GET', pattern: /^\/v1\/monitor$/,
      handler: async (req, res, params, body, tenant) => {
        const settings = await readSettings(apiHome, tenant.tenantId);
        const runs = (await listRuns(apiHome, tenant.tenantId)).slice(0, 20).map(({ id, doc }) => ({ runId: id, generatedAt: doc.generatedAt, trigger: doc.trigger, summary: doc.summary, receiptDigest: doc.receiptDigest }));
        return { cadence: settings.cadence, endpoints: settings.endpoints, lastRunAt: settings.lastRunAt, cadences: Object.keys(CADENCE_DAYS), maxEndpoints: MAX_MONITOR_ENDPOINTS, alerts: 'none: changes are recorded in each signed run (no email or webhook is sent)', runs };
      }
    },
    {
      // Body { cadence: "off" | "daily" | "weekly", endpoints: ["host" | "host:port", ...] }. Off by default;
      // daily/weekly need a paid plan (Community can save endpoints with monitoring off).
      method: 'POST', pattern: /^\/v1\/monitor$/,
      handler: async (req, res, params, body, tenant) => {
        let next;
        try { next = normalizeSettings(body); } catch (error) { throw new HttpError(400, error.message); }
        if (next.cadence !== 'off' && !(await isPaid(tenant.tenantId))) throw new HttpError(402, 'Scheduled TLS and certificate monitoring needs a paid plan (Pro, Team or Business). You can save endpoints with monitoring off.');
        const current = await readSettings(apiHome, tenant.tenantId);
        await writeSettings(apiHome, tenant.tenantId, { cadence: next.cadence, endpoints: next.endpoints, lastRunAt: current.lastRunAt ?? null, lastRunId: current.lastRunId ?? null });
        return { cadence: next.cadence, endpoints: next.endpoints, lastRunAt: current.lastRunAt ?? null };
      }
    },
    {
      // Run monitoring now for the saved endpoints (paid plans; once per 5 minutes per account). Returns the summary
      // and what changed; the full signed run is at GET /v1/monitor/runs/<runId>.
      method: 'POST', pattern: /^\/v1\/monitor\/run$/,
      handler: async (req, res, params, body, tenant) => {
        if (!(await isPaid(tenant.tenantId))) throw new HttpError(402, 'TLS and certificate monitoring needs a paid plan (Pro, Team or Business).');
        const last = manualRuns.get(tenant.tenantId) || 0;
        if (Date.now() - last < MONITOR_MANUAL_GAP_MS) { res.setHeader('Retry-After', String(Math.ceil((MONITOR_MANUAL_GAP_MS - (Date.now() - last)) / 1000))); throw new HttpError(429, 'Monitoring ran for this account in the last 5 minutes. Try again shortly.'); }
        const settings = await readSettings(apiHome, tenant.tenantId);
        if (!settings.endpoints.length) throw new HttpError(400, 'Save at least one public endpoint first (POST /v1/monitor).');
        manualRuns.set(tenant.tenantId, Date.now());
        const { runId, run } = await runMonitorOnce({ apiHome, tenantId: tenant.tenantId, signingKey: await resolveSigningKey(), probe, trigger: 'manual' });
        return { runId, generatedAt: run.generatedAt, summary: run.summary, changes: run.endpoints.filter((e) => e.changes.length).map((e) => ({ target: e.target, changes: e.changes })), receiptDigest: run.receiptDigest };
      }
    },
    {
      // One signed run (check it at POST /v1/public/verify-report).
      method: 'GET', pattern: /^\/v1\/monitor\/runs\/([^/]+)$/,
      handler: async (req, res, [runId], body, tenant) => {
        const run = await readRun(apiHome, tenant.tenantId, runId);
        if (!run) throw new HttpError(404, `No such monitoring run: ${String(runId).slice(0, 40)}`);
        return run;
      }
    },
    // ---------- subscription ----------
    {
      method: 'GET', pattern: /^\/v1\/plans$/, public: true,
      handler: async () => {
        const provider = checkoutProvider(billingEnv, fetchImpl);
        return {
          ...publicCatalog(),
          checkoutAvailable: Boolean(provider?.configured()),
          billingProvider: provider?.configured() ? provider.name : null
        };
      }
    },
    {
      // S-14 (knock-out Phase 5): self-service account deletion. Body { "confirm": "DELETE" }. Refused while a job is
      // queued or running, and while a paid subscription billed through a payment provider is active (deleting the
      // account cannot cancel billing there). Deletes the account, API key hash, subscription, repositories, job
      // records/results and uploaded files; the server's signing keys are untouched, so receipts and reports already
      // downloaded stay verifiable.
      method: 'POST', pattern: /^\/v1\/account\/delete$/,
      handler: async (req, res, params, body, tenant) => {
        if (!body || body.confirm !== 'DELETE') throw new HttpError(400, 'To delete this account and everything stored for it, send { "confirm": "DELETE" }.');
        const active = await queue.listJobs(tenant.tenantId, { limit: 200 });
        if (active.jobs.some((j) => j.status === 'queued' || j.status === 'running')) throw new HttpError(409, 'A job is still queued or running. Wait for it to finish, then delete the account.');
        const sub = await readSubscription(apiHome, tenant.tenantId);
        const ent = await entitlement(apiHome, tenant.tenantId);
        if (ent.plan !== 'community' && sub && sub.provider && sub.provider !== 'manual') throw new HttpError(409, 'This account has an active paid subscription. Cancel it from the Billing tab first (deleting the account cannot cancel billing at the payment provider), then delete the account.');
        const result = await deleteTenant(apiHome, tenant.tenantId);
        return { deleted: true, ...result, reportCreditsForfeited: ent.reportCredits || 0, note: 'Signed receipts and reports you already downloaded stay verifiable: the server signing keys are not affected.' };
      }
    },
    {
      // AD-077 (knock-out 2026-11-17): self-serve data export. One signed JSON bundle (accountExport.js) with the
      // account record (no API key hash), every stored record, and the account's files (contents up to 25 MiB, then
      // listed with SHA-256). 5 per hour per account. Check the file at POST /v1/public/verify-report.
      method: 'GET', pattern: /^\/v1\/account\/export$/,
      handler: async (req, res, params, body, tenant) => {
        const nowMs = Date.now();
        const recent = (exportTimes.get(tenant.tenantId) || []).filter((t) => nowMs - t < 3600 * 1000);
        if (recent.length >= 5) { res.setHeader('Retry-After', '3600'); throw new HttpError(429, 'You exported this account 5 times in the last hour. Try again later.'); }
        const bundle = await buildAccountExport({ apiHome, tenant, signingKey: await resolveSigningKey() });
        recent.push(nowMs);
        exportTimes.set(tenant.tenantId, recent);
        res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'content-disposition': `attachment; filename="pqc-forge-export-${bundle.generatedAt.slice(0, 10)}.json"`, 'cache-control': 'no-store' });
        res.end(JSON.stringify(bundle, null, 2));
        return null;
      }
    },
    {      method: 'GET', pattern: /^\/v1\/subscription$/,
      handler: async (req, res, params, body, tenant) => entitlement(apiHome, tenant.tenantId)
    },
    {
      method: 'POST', pattern: /^\/v1\/billing\/checkout$/,
      handler: async (req, res, params, body, tenant) => {
        const provider = checkoutProvider(billingEnv, fetchImpl);
        if (!provider || !provider.configured()) throw new HttpError(503, 'Checkout is not available yet. Contact RootSystems to buy a plan, or set PQC_FORGE_BILLING_PROVIDER=mock for local demo.');
        const item = body.item === 'report' ? 'report' : `${body.plan}:${body.interval ?? 'month'}`;
        if (item !== 'report' && (!SELF_SERVE_PLANS.includes(body.plan) || !INTERVALS.includes(body.interval ?? 'month'))) {
          throw new HttpError(400, 'Choose plan "pro" or "team" and interval "month" or "year", or item "report". Business and Self-hosted are invoiced — contact RootSystems.');
        }
        const country = normalizeCountry(body.country);
        if (!country) throw new HttpError(400, 'Choose the country you are buying from (two-letter code, e.g. "US").');
        if (isBlockedCountry(country, billingEnv)) throw new HttpError(451, 'PQC Forge is cryptographic software and cannot be sold to buyers in this country under export-control and sanctions rules.');
        const quantity = Math.min(500, Math.max(1, Number.parseInt(body.quantity ?? 1, 10) || 1));
        const returnUrl = resolveReturnUrl(body.returnUrl, billingEnv, req.headers.host ? 'https://' + String(req.headers.host).slice(0, 200) : null);
        let checkout;
        try {
          checkout = await provider.createCheckout({ tenantId: tenant.tenantId, item, quantity, returnUrl });
        } catch (error) {
          throw new HttpError(502, error.message);
        }
        if (checkout.applyImmediately) {
          const event = mockSubscriptionEvent(tenant.tenantId, checkout.item ?? item, checkout.quantity ?? quantity);
          await applySubscriptionEvent(apiHome, tenant.tenantId, event);
        }
        return { url: checkout.url, ref: checkout.ref ?? null };
      }
    },
    {
      method: 'POST', pattern: /^\/v1\/billing\/webhook\/([a-z]+)$/, public: true, raw: true,
      handler: async (req, res, [providerName], rawBody) => {
        const provider = providerByName(providerName, billingEnv, fetchImpl);
        if (!provider || !provider.configured()) throw new HttpError(404, 'Unknown billing provider.');
        let event;
        try { event = provider.verifyWebhook(rawBody, req.headers); } catch (error) { throw new HttpError(400, error.message); }
        const normalized = provider.normalize(event);
        if (!normalized) return { received: true, applied: false, reason: 'event not relevant to PQC Forge' };
        if (!(await loadTenant(apiHome, normalized.tenantId))) return { received: true, applied: false, reason: 'unknown account' };
        if (!(await claimEvent(apiHome, provider.name, normalized.eventId))) return { received: true, applied: false, reason: 'duplicate delivery' };
        // The billing country the provider saw wins over what was chosen at checkout; a sanctioned
        // country never gets access (cancellations still apply).
        if (grantsAccess(normalized) && isBlockedCountry(normalized.billingCountry, billingEnv)) {
          console.warn(`[billing] export control: refused ${normalized.kind} for account ${normalized.tenantId} (billing country blocked); refund ${normalized.providerRef ?? 'the payment'}`);
          return { received: true, applied: false, reason: 'export control: billing country is blocked; refund this payment' };
        }
        const result = await applySubscriptionEvent(apiHome, normalized.tenantId, normalized);
        return { received: true, ...result };
      }
    },
    {
      method: 'POST', pattern: /^\/v1\/gate\/check$/,
      handler: async (req, res, params, body, tenant) => {
        try {
          return await checkRepository(apiHome, tenant.tenantId, { repo: body.repo, isPrivate: body.private === true });
        } catch (error) {
          throw new HttpError(400, error.message);
        }
      }
    },
    {
      method: 'POST', pattern: /^\/v1\/gate\/release$/,
      handler: async (req, res, params, body, tenant) => {
        try { return await releaseRepository(apiHome, tenant.tenantId, body.repo); } catch (error) { throw new HttpError(400, error.message); }
      }
    },
    {
      // Every key this server has signed receipts with (current and retired), so receipts from before a
      // key rotation still verify: pass this file to `pqc-forge verify-receipt --trusted-key`.
      method: 'GET', pattern: /^\/(?:v1\/signing-keys|\.well-known\/rootsystems-signing-keys\.json)$/, public: true,
      handler: async () => keyHistory(await resolveSigningKey())
    },
    {
      // Public SAMPLE readiness report (made-up code, signed with this server's key, sample: true inside the
      // signed body). No account needed; nothing stored. Knock-out 2026-11-16, O-24.
      method: 'GET', pattern: /^\/v1\/sample\/readiness-report\.(json|html|cbom\.json)$/, public: true,
      handler: async (req, res, [format]) => {
        const sample = await sampleReadinessReport(await resolveSigningKey());
        res.writeHead(200, {
          'content-type': format === 'json' ? 'application/json; charset=utf-8' : format === 'cbom.json' ? 'application/vnd.cyclonedx+json; charset=utf-8' : 'text/html; charset=utf-8',
          'content-disposition': `${format === 'html' ? 'inline' : 'attachment'}; filename="SAMPLE-pqc-readiness-report.${format}"`,
          'cache-control': 'public, max-age=300', 'x-robots-tag': 'noindex',
          ...(format === 'html' ? { 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; img-src data:" } : {}),
        });
        res.end(format === 'json' ? sample.json : format === 'cbom.json' ? sample.cbom : sample.html);
        return null;
      }
    },
    {
      // Public check of a readiness report against the keys this server publishes (never caller-supplied keys).
      // raw: read with the 1 MiB cap (readRawBody), not the 68 MiB upload cap, because this route is public.
      method: 'POST', pattern: /^\/v1\/public\/verify-report$/, public: true, raw: true,
      handler: async (req, res, params, raw) => {
        let body = null;
        try { body = JSON.parse(Buffer.isBuffer(raw) ? raw.toString('utf8') : String(raw)); } catch { throw new HttpError(400, 'The body is not valid JSON.'); }
        const doc = body && (body.report || body);
        if (!doc || typeof doc !== 'object') throw new HttpError(400, 'Send the signed readiness report JSON (or { "report": ... }).');
        // Optional { report, cbom }: cbom is the CBOM file's exact text; the answer says whether it is the one the report names.
        return publicVerifyReport(doc, keyHistory(await resolveSigningKey()).keys, { cbomText: body && body.report && typeof body.cbom === 'string' ? body.cbom : null });
      }
    },
    {
      method: 'POST', pattern: /^\/v1\/verify-receipt$/,
      handler: async (req, res, params, body) => {
        if (!body.receipt) throw new HttpError(400, 'Body requires a receipt.');
        return verifyReceipt(body.receipt, { trustedPublicKeys: body.trustedPublicKeys ?? null });
      }
    }
  ];

  const resolvedWebDist = webDistPath ? path.resolve(webDistPath) : null;

  const server = createServer(async (req, res) => {
    // Baseline response hardening on every route, including the static
    // dashboard: never let a browser guess a content-type into something
    // executable, and never leak this origin's URLs (job ids, tenant ids)
    // to a third party via the Referer header on an outbound link.
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    // Permissive CORS: the dashboard authenticates with a bearer API key in
    // a header, never a cookie, so there is no ambient credential for a
    // third-party origin to ride along with — `*` here does not widen what
    // a caller can do, only where a browser will let a script call from.
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'authorization, content-type, webhook-id, webhook-timestamp, webhook-signature');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }
    try {
      await ensureReconciled();
      const url = new URL(req.url, 'http://internal');
      // E2: a path-traversal request gets a JSON 400 (it used to fall through to an HTML page).
      let decodedPath;
      try { decodedPath = decodeURIComponent(url.pathname); } catch { send(res, 400, { error: 'Invalid path.' }); return; }
      if (/(^|[/\\])\.\.([/\\]|$)/.test(decodedPath) || /(^|\/)(%2e|\.){2}(\/|%2f|%5c|$)/i.test(req.url)) { send(res, 400, { error: 'Path traversal is not allowed.' }); return; }
      const route = routes.find((candidate) => candidate.method === req.method && candidate.pattern.test(url.pathname));
      if (!route) {
        if (req.method === 'GET' && resolvedWebDist && !url.pathname.startsWith('/v1/')) {
          const file = await resolveStaticFile(resolvedWebDist, url.pathname);
          if (file) {
            const data = await fs.readFile(file);
            const type = CONTENT_TYPES[path.extname(file).toLowerCase()] ?? 'application/octet-stream';
            // QA 2026-11-18 F12: the dashboard holds the API key in the browser, so its pages get HSTS, no framing and a
            // CSP that loads code only from this origin (the built dashboard has no inline scripts; inline styles allowed).
            // connect-src stays open to https and local hosts: the Connect panel lets a customer point the dashboard at
            // another PQC Forge API (self-hosted or local).
            if (type.startsWith('text/html')) {
              res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
              res.setHeader('X-Frame-Options', 'DENY');
              res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https: http://localhost:* http://127.0.0.1:*; font-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
            }
            res.writeHead(200, { 'content-type': type });
            res.end(data);
            return;
          }
        }
        send(res, 404, { error: 'Not found.' });
        return;
      }
      const match = route.pattern.exec(url.pathname);
      const tenant = route.public ? null : await requireTenant(req);
      const body = req.method === 'GET' ? {} : route.raw ? await readRawBody(req) : await readJsonBody(req);
      const result = await route.handler(req, res, match.slice(1), body, tenant);
      if (res.headersSent || res.writableEnded) return; // the handler wrote a file download itself
      send(res, route.status ?? 200, result);
    } catch (error) {
      const statusCode = error.statusCode ?? 500;
      if (statusCode >= 500 && !(error instanceof HttpError)) {
        // Never leak internals of an unexpected failure to the caller.
        console.error(error);
        send(res, 500, { error: 'Internal server error.' });
      } else {
        send(res, statusCode, { error: error.message });
      }
    }
  });

  // PF-05 scheduler: off unless the caller asks for it (the production entry point does). One pass at a time; it
  // never keeps the process alive and stops when the server closes.
  let monitorPass = null;
  const runMonitorPass = async (now = new Date()) => {
    if (monitorPass) return monitorPass;
    monitorPass = (async () => {
      try { return await runDueMonitors({ apiHome, signingKey: await resolveSigningKey(), probe, isPaid, now }); }
      catch (error) { console.error('[monitor] scheduler pass failed:', error.message); return []; }
      finally { monitorPass = null; }
    })();
    return monitorPass;
  };
  if (monitorScheduler && process.env.DISABLE_BACKGROUND_JOBS !== "1") {
    const timer = setInterval(() => { runMonitorPass(); }, monitorTickMs);
    timer.unref();
    server.on('close', () => clearInterval(timer));
  } else if (monitorScheduler) {
    console.log('[monitor] Background jobs disabled (DISABLE_BACKGROUND_JOBS=1).');
  }

  return { server, queue, apiHome, runMonitorPass };
}

export async function provisionTenant(apiHome, name) {
  await fs.mkdir(apiHome, { recursive: true });
  return createTenant(apiHome, { name });
}

export { tenantJobsDirectory, tenantWorkspacesDirectory };
