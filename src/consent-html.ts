/**
 * @module consent-html
 *
 * HTML templates for the two-step OAuth 2.1 consent UI (Step 1: DoorKing Sign-In, Step 2: Permissions & Relays).
 */

import {
  liveRelaysUnavailableLabel,
  type ConnType,
  type LiveRelaysReason,
  type SystemFamily,
} from './client.ts';

export interface PortalGateRelays {
  phone: string;
  siteName: string;
  relays: Array<{ relay: number; name: string; hidden: boolean }>;
  // False when the gate's connection type/family/board revision has no live relays.
  liveRelays?: boolean;
  liveRelaysReason?: LiveRelaysReason;
  liveRelaysMessage?: string | null;
  connType?: ConnType;
  systemFamily?: SystemFamily;
  openableRelays?: number[];
}

export interface SocialProviderInfo {
  id: string;
  kind: string;
  name: string;
  googleClientId?: string;
}

export interface ConsentPageParams {
  consentId: string;
  clientName: string;
  redirectUri: string;
  requestedScopes: string[];
  allowWorkingCopyWrites: boolean;
  allowPhysical: boolean;
  signedInUser?: string;
  isResidentOnly?: boolean;
  authClass?: 'full' | 'social_resident';
  hasHiddenStaffGates?: boolean;
  hasEligibleResidentGates?: boolean;
  portalRelays?: PortalGateRelays[];
  ssoProviders?: Array<{ id: string; name: string }>;
  socialProviders?: SocialProviderInfo[];
  siteName?: string;
  error?: string;
}

export function escapeHtml(s: string): string {
  return s.replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] ?? c,
  );
}

function formatRedirectHost(redirectUri: string): string {
  try {
    const parsed = new URL(redirectUri);
    return parsed.host || parsed.protocol.replace(/:$/, '') || redirectUri;
  } catch {
    return redirectUri;
  }
}

function renderSocialBadge(kind: string, name: string): string {
  switch (kind.toLowerCase()) {
    case 'google':
      return '<span class="soc-ico" aria-hidden="true"><svg viewBox="0 0 18 18" width="16" height="16"><path fill="#4285F4" d="M17.64 9.2c0-.64-.06-1.25-.16-1.84H9v3.48h4.84a4.14 4.14 0 0 1-1.8 2.72v2.26h2.92c1.7-1.57 2.68-3.88 2.68-6.62z"/><path fill="#34A853" d="M9 18c2.43 0 4.47-.8 5.96-2.18l-2.92-2.26c-.8.54-1.84.86-3.04.86-2.34 0-4.32-1.58-5.03-3.71H.96v2.33A9 9 0 0 0 9 18z"/><path fill="#FBBC05" d="M3.97 10.71a5.41 5.41 0 0 1 0-3.42V4.96H.96a9 9 0 0 0 0 8.08l3.01-2.33z"/><path fill="#EA4335" d="M9 3.58c1.32 0 2.5.45 3.44 1.35l2.58-2.58C13.46.89 11.43 0 9 0A9 9 0 0 0 .96 4.96l3.01 2.33C4.68 5.16 6.66 3.58 9 3.58z"/></svg></span>';
    case 'microsoft':
      return '<span class="soc-ico" aria-hidden="true"><svg viewBox="0 0 18 18" width="16" height="16"><rect x="1" y="1" width="7.5" height="7.5" fill="#F25022"/><rect x="9.5" y="1" width="7.5" height="7.5" fill="#7FBA00"/><rect x="1" y="9.5" width="7.5" height="7.5" fill="#00A4EF"/><rect x="9.5" y="9.5" width="7.5" height="7.5" fill="#FFB900"/></svg></span>';
    case 'apple':
      return '<span class="soc-ico" aria-hidden="true"><svg viewBox="0 0 18 18" width="16" height="16"><path fill="currentColor" d="M14.3 9.5c0-2 1.6-3 1.7-3.1-.9-1.3-2.3-1.5-2.8-1.5-1.2-.1-2.3.7-2.9.7-.6 0-1.5-.7-2.5-.7-1.3 0-2.5.8-3.1 1.9-1.4 2.3-.4 5.8.9 7.7.6.9 1.4 2 2.4 1.9.9 0 1.3-.6 2.5-.6 1.1 0 1.5.6 2.5.6 1 0 1.7-.9 2.3-1.8.7-1.1 1-2.1 1-2.1 0 0-2-.8-2-3zm-2-5.8c.5-.6.9-1.5.8-2.4-.8 0-1.7.5-2.2 1.1-.5.5-.9 1.4-.8 2.3.9.1 1.7-.4 2.2-1z"/></svg></span>';
    case 'facebook':
      return '<span class="soc-ico" aria-hidden="true"><svg viewBox="0 0 18 18" width="16" height="16"><path fill="#1877F2" d="M18 9a9 9 0 1 0-10.4 8.9v-6.3H5.3V9h2.3V7c0-2.3 1.4-3.5 3.4-3.5 1 0 2 .2 2 .2v2.2h-1.1c-1.1 0-1.5.7-1.5 1.4V9h2.5l-.4 2.6h-2.1v6.3A9 9 0 0 0 18 9z"/></svg></span>';
    case 'linkedin':
      return '<span class="soc-ico" aria-hidden="true"><svg viewBox="0 0 18 18" width="16" height="16"><rect width="18" height="18" rx="3" fill="#0A66C2"/><path fill="#fff" d="M5.2 7.2H3v7.5h2.2V7.2zm-1.1-3.5a1.3 1.3 0 1 0 0 2.6 1.3 1.3 0 0 0 0-2.6zm10.9 6.6c0-2.1-1.1-3.2-2.8-3.2-1.1 0-1.9.6-2.2 1.2v-1H7.9v7.4H10v-4c0-1 .5-1.7 1.5-1.7.9 0 1.3.6 1.3 1.7v4H15v-4.4z"/></svg></span>';
    default: {
      const initial = (name.trim().charAt(0) || '?').toUpperCase();
      return `<span class="soc-ico soc-mono" aria-hidden="true">${escapeHtml(initial)}</span>`;
    }
  }
}

export function renderConsentErrorPage(message: string): string {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorization Error — DoorKing MCP</title>
<style>
  body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px}
  .card{background:#1e293b;border-radius:16px;padding:24px;max-width:420px;width:100%;box-shadow:0 12px 32px rgba(0,0,0,.35)}
  h2{margin:0;font-size:1.1rem;line-height:1.45}
</style></head>
<body><div class="card"><h2>${escapeHtml(message)}</h2></div></body></html>`;
}

export function renderConsentPage(params: ConsentPageParams): string {
  const {
    consentId,
    clientName,
    redirectUri,
    requestedScopes,
    allowWorkingCopyWrites,
    allowPhysical,
    signedInUser,
    isResidentOnly = false,
    authClass = 'full',
    hasHiddenStaffGates = false,
    hasEligibleResidentGates = true,
    portalRelays = [],
    ssoProviders = [],
    socialProviders = [],
    siteName = '',
    error = '',
  } = params;
  const heading = siteName.trim() || 'DoorKing Gate Manager';

  const isSocialResident = authClass === 'social_resident';
  const effectiveResidentOnly = isResidentOnly || isSocialResident;
  const redirectHost = formatRedirectHost(redirectUri);
  const stageChecked =
    !effectiveResidentOnly && allowWorkingCopyWrites && requestedScopes.includes('doorking:stage');
  const physicalChecked =
    !effectiveResidentOnly && allowPhysical && requestedScopes.includes('doorking:physical');

  const stageBox =
    !effectiveResidentOnly && allowWorkingCopyWrites
      ? `<label class="check"><input type="checkbox" name="allow_stage" value="1"${stageChecked ? ' checked' : ''}><span>Allow staging working-copy edits &amp; pulls (Admin/Editor)</span></label>`
      : '';
  const physicalBox =
    !effectiveResidentOnly && allowPhysical
      ? `<label class="check"><input type="checkbox" name="allow_physical" value="1"${physicalChecked ? ' checked' : ''}><span>Allow physical gate Send &amp; timed relay control (Admin)</span></label>`
      : '';

  const ssoButtons = ssoProviders
    .map(
      (p) =>
        `<button type="button" class="alt" data-sso="${escapeHtml(p.id)}">Sign in with ${escapeHtml(p.name)}</button>`,
    )
    .join('');

  const socialSection = socialProviders.length
    ? `<div class="sep"><span>Resident Portal sign-in</span></div>
  <p class="hint">For residents only — grants Resident Portal access only.</p>
  <div id="socialStack" class="stack">${socialProviders
    .map(
      (p) =>
        `<button type="button" class="social-btn" data-social="${escapeHtml(p.id)}" data-social-kind="${escapeHtml(p.kind)}" aria-label="Continue with ${escapeHtml(p.name)} (Resident Portal)">${renderSocialBadge(p.kind, p.name)}<span>Continue with ${escapeHtml(p.name)}</span></button>`,
    )
    .join('')}</div>`
    : '';

  const switchHref = `/oauth/consent/${escapeHtml(consentId)}?switch=1`;
  const hiddenStaffNotice =
    isSocialResident && hasHiddenStaffGates
      ? `<div class="notice" role="status"><strong>Resident Portal access only.</strong> Staff or admin gates on your account are hidden while signed in with a social provider. <a href="${switchHref}">Switch account</a> and sign in with your password, passkey, or staff SSO to grant staff gate permissions.</div>`
      : isSocialResident &&
          requestedScopes.some((s) => s === 'doorking:stage' || s === 'doorking:physical')
        ? `<div class="notice" role="status"><strong>Resident Portal access only.</strong> Social sign-in can only grant Resident Portal permissions (<code>doorking:portal</code>). <a href="${switchHref}">Switch account</a> for staff access.</div>`
        : '';

  const noEligibleResidentNotice =
    isSocialResident && !hasEligibleResidentGates
      ? `<div class="notice" role="status">No Resident Portal gates are eligible for social sign-in on this account. <a href="${switchHref}">Switch account</a> to sign in with your password, passkey, or staff SSO.</div>`
      : '';

  const relaySection = portalRelays.length
    ? `<div class="box"><div class="box-title">Gate entrances this AI client can open</div>${portalRelays
        .map((g) => {
          const familyBadgeText =
            g.systemFamily === 'series1812' ? '1812' : g.systemFamily === 'series4e' ? '4E' : '';
          const badge = familyBadgeText ? ` <span class="badge">${familyBadgeText}</span>` : '';
          const countLabel =
            g.systemFamily === 'series1812' && Array.isArray(g.openableRelays)
              ? ` <span class="hint" style="display:inline;margin:0">(${g.openableRelays.length} relays)</span>`
              : '';
          const showHeader = portalRelays.length > 1 || Boolean(badge);
          const unavailableText =
            g.liveRelaysMessage?.trim() ||
            (g.systemFamily
              ? liveRelaysUnavailableLabel(g.connType, g.systemFamily, g.liveRelaysReason)
              : 'Live relay control is unavailable');
          return `
          ${showHeader ? `<div class="gate-lbl">${escapeHtml(g.siteName || g.phone)}${badge}${countLabel}</div>` : ''}
          ${
            g.liveRelays === false
              ? `<p class="hint">${showHeader ? '' : `${escapeHtml(g.siteName || g.phone)}: `}${escapeHtml(unavailableText)}</p>`
              : g.relays
                  .map(
                    (r) =>
                      `<label class="check compact"><input type="checkbox" name="relay" value="${escapeHtml(`${g.phone}:${r.relay}`)}"${!r.hidden ? ' checked' : ''}><span>${escapeHtml(r.name || `Relay ${r.relay}`)}</span></label>`,
                  )
                  .join('')
          }
        `;
        })
        .join('')}
        <label class="check compact" style="margin-top:8px;padding-top:8px;border-top:1px solid #334155"><input type="checkbox" name="allow_activity" value="1"><span>Allow viewing my recent gate activity</span></label>
      </div>`
    : isSocialResident && hasEligibleResidentGates
      ? `<div class="box"><div class="box-title">Resident Portal access</div><p class="hint" style="margin:0 0 8px">No gate entrances are currently enabled for remote opening on your resident gates.</p><label class="check compact"><input type="checkbox" name="allow_activity" value="1"><span>Allow viewing my recent gate activity</span></label></div>`
      : '';

  const badgeHtml = isSocialResident
    ? ' <span class="badge">Resident &middot; Social</span>'
    : effectiveResidentOnly
      ? ' <span class="badge">Resident</span>'
      : '';
  const approveDisabled = isSocialResident && !hasEligibleResidentGates ? ' disabled' : '';

  // Primary submit button is always FIRST in DOM order so pressing Enter triggers Authorize/Continue,
  // while CSS flex-direction: row-reverse keeps Deny visually on the left.
  const bodyHtml = signedInUser
    ? `<div class="who"><span>Signed in as <strong>${escapeHtml(signedInUser)}</strong>${badgeHtml}</span> <a href="${switchHref}">Switch account</a></div>
  <input type="hidden" name="use_session" value="1">
  ${hiddenStaffNotice}
  ${noEligibleResidentNotice}
  ${relaySection}
  ${stageBox}
  ${physicalBox}
  <div class="row">
    <button class="ok" type="submit" name="decision" value="approve"${approveDisabled}>Authorize</button>
    <button class="no" type="submit" name="decision" value="deny" formnovalidate>Deny</button>
  </div>`
    : `<div class="stack">
    <button type="button" class="ok" id="pkBtn">Sign in with passkey</button>
    ${ssoButtons}
  </div>
  <div id="dynSso" class="stack"></div>
  <div class="sep"><span>or username &amp; password</span></div>
  <label for="u">Username or email</label><input id="u" name="user" type="text" autocomplete="username" required>
  <div id="pwWrap"><label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required></div>
  <div id="ssoReqNote" style="display:none;color:#94a3b8;font-size:.86rem;margin-bottom:10px">Your organization requires single sign-on for this account.</div>
  <div class="row">
    <button class="ok" type="submit" id="pwNextBtn">Continue</button>
    <button class="no" type="submit" name="decision" value="deny" formnovalidate>Deny</button>
  </div>
  ${socialSection}`;

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize DoorKing MCP</title>
<style>
  body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px}
  .card{background:#1e293b;border-radius:16px;padding:24px;max-width:420px;width:100%;box-shadow:0 12px 32px rgba(0,0,0,.35)}
  h1{margin:0 0 8px;font-size:1.25rem} p{margin:0 0 12px;color:#94a3b8;font-size:.92rem;line-height:1.45}
  .redir{background:#0f172a;border:1px solid #334155;border-radius:8px;padding:7px 10px;margin:0 0 14px;font-size:.8rem;color:#94a3b8;word-break:break-all}
  .redir code{color:#38bdf8;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
  .who{background:#0f172a;border-radius:10px;padding:12px;margin-bottom:14px;font-size:.9rem;display:flex;justify-content:space-between;align-items:center;gap:8px}
  .who a{color:#38bdf8;text-decoration:none;font-size:.82rem;white-space:nowrap}
  .badge{display:inline-block;background:#0369a1;color:#e0f2fe;font-size:.72rem;padding:2px 7px;border-radius:999px;margin-left:4px;vertical-align:middle}
  .box{background:#0f172a;border-radius:12px;padding:12px 14px;margin-bottom:14px}
  .box-title{font-size:.8rem;font-weight:600;color:#94a3b8;text-transform:uppercase;letter-spacing:.04em;margin-bottom:8px}
  .gate-lbl{font-size:.82rem;font-weight:600;color:#cbd5e1;margin:8px 0 4px}
  .stack{display:flex;flex-direction:column;gap:8px;margin-bottom:14px}
  .stack:empty{display:none}
  .sep{display:flex;align-items:center;gap:10px;color:#64748b;font-size:.8rem;margin:14px 0}
  .sep:before,.sep:after{content:"";flex:1;height:1px;background:#334155}
  label{display:block;font-size:.85rem;margin-bottom:4px;color:#cbd5e1}
  input[type=text],input[type=password]{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:10px;border:1px solid #334155;background:#0f172a;color:#f8fafc;margin-bottom:12px;font-size:.95rem}
  .check{display:flex;gap:8px;align-items:flex-start;margin:10px 0 14px;font-size:.88rem;color:#cbd5e1;cursor:pointer}
  .check.compact{margin:6px 0}
  .err{background:#7f1d1d;color:#fecaca;padding:10px 12px;border-radius:10px;margin-bottom:12px;font-size:.88rem}
  .notice{background:#0c2d48;border:1px solid #0284c7;color:#bae6fd;padding:10px 12px;border-radius:10px;margin-bottom:14px;font-size:.84rem;line-height:1.45}
  .notice a{color:#38bdf8;font-weight:600;text-decoration:underline}
  .notice code{color:#e0f2fe;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
  .hint{margin:0 0 10px;color:#94a3b8;font-size:.82rem;line-height:1.4}
  .row{display:flex;flex-direction:row-reverse;gap:10px;margin-top:8px}
  button{flex:1;padding:11px;border:0;border-radius:999px;font-weight:600;cursor:pointer;font-size:.95rem}
  .ok{background:#0284c7;color:#fff} .alt{background:#334155;color:#f8fafc} .no{background:#334155;color:#e2e8f0}
  .social-btn{display:flex;align-items:center;justify-content:center;gap:10px;background:#0f172a;color:#f8fafc;border:1px solid #334155;padding:10px 14px;font-size:.9rem}
  .social-btn:hover:not(:disabled){background:#1e293b;border-color:#475569}
  .soc-ico{display:inline-flex;align-items:center;justify-content:center;width:18px;height:18px;flex:0 0 18px}
  .soc-mono{border-radius:999px;background:#334155;color:#f8fafc;font-size:.72rem;font-weight:700}
  button:disabled{opacity:.6;cursor:wait}
</style></head>
<body><form id="consentForm" class="card" method="POST" action="/oauth/approve">
  <h1>${escapeHtml(heading)}</h1>
  <p>${signedInUser ? `Choose which permissions <strong>${escapeHtml(clientName)}</strong> should receive:` : `Sign in to choose permissions for <strong>${escapeHtml(clientName)}</strong>.`}</p>
  <div class="redir">Redirects back to <code>${escapeHtml(redirectHost)}</code></div>
  <div id="errBox" class="err" style="display:${error ? 'block' : 'none'}">${escapeHtml(error)}</div>
  <input type="hidden" name="consent_id" value="${escapeHtml(consentId)}">
  ${bodyHtml}
</form>
<script>
(() => {
  const errBox = document.getElementById('errBox');
  const showErr = (m) => { errBox.textContent = m; errBox.style.display = 'block'; };
  const b64uToBuf = (s) => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/') + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));
  const bufToB64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');

  let hasHashError = false;
  if (window.location.hash) {
    const sm = /^#social-error=(.+)$/.exec(window.location.hash);
    if (sm && sm[1]) {
      hasHashError = true;
      try {
        showErr(decodeURIComponent(sm[1].replace(/\\+/g, ' ')));
      } catch {
        showErr(sm[1]);
      }
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, '', (window.location.pathname || '') + (window.location.search || ''));
      }
    }
  }

  // Cross-site redirects (from Gemini/Claude or Google SSO) withhold SameSite=Strict session
  // cookies on the initial GET. Probe same-origin /api/session once; if already signed in,
  // perform a same-site navigation so Step 2 (permissions) loads automatically.
  // Skip when switching accounts (?switch=1) or when an error (e.g. step-up required) is displayed.
  if (${signedInUser || error ? 'false' : 'true'} && !window.location.search.includes('s=1') && !window.location.search.includes('switch=1') && !hasHashError) {
    fetch('/api/session', { credentials: 'same-origin' })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d && d.loggedIn && d.user) {
          window.location.replace('/oauth/consent/${escapeHtml(consentId)}?s=1');
        }
      })
      .catch(() => {});
  }

  const form = document.getElementById('consentForm');
  const pwNextBtn = document.getElementById('pwNextBtn');
  const pwWrap = document.getElementById('pwWrap');
  if (form && pwNextBtn) {
    form.addEventListener('submit', async (e) => {
      if (e.submitter && e.submitter.getAttribute('name') === 'decision' && e.submitter.getAttribute('value') === 'deny') {
        return;
      }
      e.preventDefault();
      if (pwWrap && pwWrap.style.display === 'none') {
        showErr('Your organization requires single sign-on for this account.');
        return;
      }
      const u = (document.getElementById('u') || {}).value || '';
      const p = (document.getElementById('p') || {}).value || '';
      if (!u.trim() || !p) { showErr('Enter your username/email and password.'); return; }
      pwNextBtn.disabled = true; errBox.style.display = 'none';
      try {
        const r = await fetch('/api/session', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ user: u.trim(), password: p }) });
        const d = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(d.error || 'Invalid username or password');
        window.location.href = '/oauth/consent/${escapeHtml(consentId)}';
      } catch (err) {
        showErr(err.message || String(err));
        pwNextBtn.disabled = false;
      }
    });
  }

  const pkBtn = document.getElementById('pkBtn');
  if (pkBtn) {
    if (!window.PublicKeyCredential) { pkBtn.style.display = 'none'; }
    pkBtn.addEventListener('click', async () => {
      pkBtn.disabled = true; errBox.style.display = 'none';
      try {
        const r1 = await fetch('/api/passkey/options', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
        const opts = await r1.json();
        if (!r1.ok) throw new Error(opts.error || 'Passkey sign-in unavailable');
        const publicKey = {
          ...opts,
          challenge: b64uToBuf(opts.challenge),
          allowCredentials: (opts.allowCredentials || []).map(c => ({ ...c, id: b64uToBuf(c.id) })),
        };
        const cred = await navigator.credentials.get({ publicKey });
        if (!cred) throw new Error('Passkey sign-in cancelled');
        const payload = {
          id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
          response: {
            authenticatorData: bufToB64u(cred.response.authenticatorData),
            clientDataJSON: bufToB64u(cred.response.clientDataJSON),
            signature: bufToB64u(cred.response.signature),
            userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null,
          },
          clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
        };
        const r2 = await fetch('/api/passkey/session', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ response: payload }) });
        const d2 = await r2.json();
        if (!r2.ok) throw new Error(d2.error || 'Passkey sign-in failed');
        window.location.href = '/oauth/consent/${escapeHtml(consentId)}';
      } catch (err) {
        if (err && err.name !== 'NotAllowedError') showErr(err.message || String(err));
        pkBtn.disabled = false;
      }
    });
  }

  const returnToCookie = () => {
    const secure = window.location.protocol === 'https:' ? '; Secure' : '';
    document.cookie = 'dk_return_to=' + encodeURIComponent('/oauth/consent/${escapeHtml(consentId)}') + '; Path=/; Max-Age=600; SameSite=Lax' + secure;
  };
  const bindSsoButton = (btn) => {
    btn.addEventListener('click', async () => {
      btn.disabled = true; errBox.style.display = 'none';
      try {
        returnToCookie();
        const r = await fetch('/api/sso/start', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ provider: btn.dataset.sso }) });
        const d = await r.json().catch(() => ({}));
        if (!r.ok || !d.url) throw new Error(d.error || 'Could not start SSO');
        window.location.href = d.url;
      } catch (err) {
        showErr(err.message || String(err));
        btn.disabled = false;
      }
    });
  };
  const staticSsoBtns = Array.from(document.querySelectorAll('[data-sso]'));
  const staticSsoIds = new Set(staticSsoBtns.map((b) => b.dataset.sso));
  staticSsoBtns.forEach(bindSsoButton);

  const bindSocialButton = (btn) => {
    btn.addEventListener('click', async () => {
      btn.disabled = true; errBox.style.display = 'none';
      try {
        returnToCookie();
        const r = await fetch('/api/social/start', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ provider: btn.dataset.social }) });
        const d = await r.json().catch(() => ({}));
        if (!r.ok || !d.url) throw new Error(d.error || 'Could not start social sign-in');
        window.location.href = d.url;
      } catch (err) {
        showErr(err.message || String(err));
        btn.disabled = false;
      }
    });
  };
  Array.from(document.querySelectorAll('[data-social]')).forEach(bindSocialButton);

  const uInput = document.getElementById('u');
  const pInput = document.getElementById('p');
  const dynSso = document.getElementById('dynSso');
  const ssoReqNote = document.getElementById('ssoReqNote');
  if (uInput && dynSso) {
    let lookupTimer = null;
    let lookupSeq = 0;
    let lastLookedUp = '';

    const setSsoRequired = (required) => {
      if (pwWrap) pwWrap.style.display = required ? 'none' : '';
      if (pwNextBtn) pwNextBtn.style.display = required ? 'none' : '';
      if (pInput) pInput.required = !required;
      if (ssoReqNote) ssoReqNote.style.display = required ? 'block' : 'none';
    };

    const clearDynamicSso = () => {
      dynSso.replaceChildren();
      staticSsoBtns.forEach((b) => { b.className = 'alt'; });
    };

    const resetLookup = () => {
      clearTimeout(lookupTimer);
      lookupSeq += 1;
      lastLookedUp = '';
      clearDynamicSso();
      setSsoRequired(false);
    };

    const runLookup = async (raw) => {
      const identifier = String(raw || '').trim();
      if (!identifier) { resetLookup(); return; }
      const key = identifier.toLowerCase();
      if (key === lastLookedUp) return;
      const seq = ++lookupSeq;
      lastLookedUp = key;
      try {
        const r = await fetch('/api/auth/lookup', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ identifier }),
        });
        if (seq !== lookupSeq) return;
        if (!r.ok) {
          lastLookedUp = '';
          clearDynamicSso();
          setSsoRequired(false);
          return;
        }
        const data = await r.json().catch(() => ({}));
        if (seq !== lookupSeq) return;

        const providers = Array.isArray(data && data.providers) ? data.providers : [];
        const seen = new Set(staticSsoIds);
        const toRender = [];
        const matchedStaticIds = new Set();
        for (const p of providers) {
          if (!p || typeof p.id !== 'string' || !p.id || typeof p.name !== 'string' || !p.name) continue;
          if (staticSsoIds.has(p.id)) {
            matchedStaticIds.add(p.id);
            continue;
          }
          if (seen.has(p.id)) continue;
          seen.add(p.id);
          toRender.push(p);
        }

        const hasVisibleSso = staticSsoBtns.length + toRender.length > 0;
        const requireSso = Boolean(data && data.ssoRequired === true && hasVisibleSso);

        clearDynamicSso();
        for (const p of toRender) {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = requireSso ? 'ok' : 'alt';
          btn.dataset.sso = p.id;
          btn.textContent = 'Sign in with ' + p.name;
          bindSsoButton(btn);
          dynSso.appendChild(btn);
        }
        if (requireSso) {
          staticSsoBtns.forEach((b) => {
            if (matchedStaticIds.has(b.dataset.sso)) b.className = 'ok';
          });
        }
        setSsoRequired(requireSso);
      } catch {
        if (seq !== lookupSeq) return;
        lastLookedUp = '';
        clearDynamicSso();
        setSsoRequired(false);
      }
    };

    uInput.addEventListener('input', () => {
      clearTimeout(lookupTimer);
      if (!uInput.value.trim()) { resetLookup(); return; }
      lookupTimer = setTimeout(() => { void runLookup(uInput.value); }, 300);
    });

    uInput.addEventListener('blur', () => {
      clearTimeout(lookupTimer);
      if (!uInput.value.trim()) { resetLookup(); return; }
      void runLookup(uInput.value);
    });
  }
})();
</script></body></html>`;
}
