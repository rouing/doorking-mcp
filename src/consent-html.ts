/**
 * @module consent-html
 *
 * HTML templates for the two-step OAuth 2.1 consent UI (Step 1: DoorKing Sign-In, Step 2: Permissions & Relays).
 */

export interface PortalGateRelays {
  phone: string;
  siteName: string;
  relays: Array<{ relay: number; name: string; hidden: boolean }>;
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
  portalRelays?: PortalGateRelays[];
  ssoProviders?: Array<{ id: string; name: string }>;
  siteName?: string;
  error?: string;
}

export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] ?? c));
}

function formatRedirectHost(redirectUri: string): string {
  try {
    const parsed = new URL(redirectUri);
    return parsed.host || parsed.protocol.replace(/:$/, '') || redirectUri;
  } catch {
    return redirectUri;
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
    portalRelays = [],
    ssoProviders = [],
    siteName = '',
    error = '',
  } = params;
  const heading = siteName.trim() || 'DoorKing Gate Manager';

  const redirectHost = formatRedirectHost(redirectUri);
  const stageChecked = !isResidentOnly && allowWorkingCopyWrites && requestedScopes.includes('doorking:stage');
  const physicalChecked = !isResidentOnly && allowPhysical && requestedScopes.includes('doorking:physical');

  const stageBox = !isResidentOnly && allowWorkingCopyWrites
    ? `<label class="check"><input type="checkbox" name="allow_stage" value="1"${stageChecked ? ' checked' : ''}><span>Allow staging working-copy edits &amp; pulls (Admin/Editor)</span></label>`
    : '';
  const physicalBox = !isResidentOnly && allowPhysical
    ? `<label class="check"><input type="checkbox" name="allow_physical" value="1"${physicalChecked ? ' checked' : ''}><span>Allow physical gate Send &amp; timed relay control (Admin)</span></label>`
    : '';

  const ssoButtons = ssoProviders.map((p) => (
    `<button type="button" class="alt" data-sso="${escapeHtml(p.id)}">Sign in with ${escapeHtml(p.name)}</button>`
  )).join('');

  const relaySection = portalRelays.length
    ? `<div class="box"><div class="box-title">Gate entrances this AI client can open</div>${portalRelays.map((g) => `
          ${portalRelays.length > 1 ? `<div class="gate-lbl">${escapeHtml(g.siteName || g.phone)}</div>` : ''}
          ${g.relays.map((r) => `<label class="check compact"><input type="checkbox" name="relay" value="${escapeHtml(`${g.phone}:${r.relay}`)}"${!r.hidden ? ' checked' : ''}><span>${escapeHtml(r.name || `Relay ${r.relay}`)}</span></label>`).join('')}
        `).join('')}
        <label class="check compact" style="margin-top:8px;padding-top:8px;border-top:1px solid #334155"><input type="checkbox" name="allow_activity" value="1"><span>Allow viewing my recent gate activity</span></label>
      </div>`
    : '';

  // Primary submit button is always FIRST in DOM order so pressing Enter triggers Authorize/Continue,
  // while CSS flex-direction: row-reverse keeps Deny visually on the left.
  const bodyHtml = signedInUser
    ? `<div class="who"><span>Signed in as <strong>${escapeHtml(signedInUser)}</strong>${isResidentOnly ? ' <span class="badge">Resident</span>' : ''}</span> <a href="/oauth/consent/${escapeHtml(consentId)}?switch=1">Switch account</a></div>
  <input type="hidden" name="use_session" value="1">
  ${relaySection}
  ${stageBox}
  ${physicalBox}
  <div class="row">
    <button class="ok" type="submit" name="decision" value="approve">Authorize</button>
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
  </div>`;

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
  .row{display:flex;flex-direction:row-reverse;gap:10px;margin-top:8px}
  button{flex:1;padding:11px;border:0;border-radius:999px;font-weight:600;cursor:pointer;font-size:.95rem}
  .ok{background:#0284c7;color:#fff} .alt{background:#334155;color:#f8fafc} .no{background:#334155;color:#e2e8f0}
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

  // Cross-site redirects (from Gemini/Claude or Google SSO) withhold SameSite=Strict session
  // cookies on the initial GET. Probe same-origin /api/session once; if already signed in,
  // perform a same-site navigation so Step 2 (permissions) loads automatically.
  // Skip when switching accounts (?switch=1) or when an error (e.g. step-up required) is displayed.
  if (${signedInUser || error ? 'false' : 'true'} && !window.location.search.includes('s=1') && !window.location.search.includes('switch=1')) {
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

  const bindSsoButton = (btn) => {
    btn.addEventListener('click', async () => {
      btn.disabled = true; errBox.style.display = 'none';
      try {
        document.cookie = 'dk_return_to=' + encodeURIComponent('/oauth/consent/${escapeHtml(consentId)}') + '; Path=/; Max-Age=600; SameSite=Lax; Secure';
        const r = await fetch('/api/sso/start', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ provider: btn.dataset.sso }) });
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
