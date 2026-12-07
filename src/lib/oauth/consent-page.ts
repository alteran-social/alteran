import { htmlEscape } from './consent';

export type ConsentSignIn =
  | { readonly tag: 'signedIn'; readonly handle: string }
  | { readonly tag: 'passwordRequired'; readonly handle: string; readonly error?: string };

export type ConsentPageView = {
  readonly clientName: string;
  readonly clientId: string;
  readonly isLoopbackClient: boolean;
  readonly permissionItemsHtml: string;
  readonly universalSpaceWarningHtml: string;
  readonly scope: string;
  readonly requestUri: string;
  readonly csrf: string;
  readonly signIn: ConsentSignIn;
};

// The consent CSP is `default-src 'none'; style-src 'unsafe-inline'`, so the
// page carries its own styles and cannot load fonts, images or scripts.
const STYLES = `
    :root {
      color-scheme: light dark;
      --bg: #f5f4f1; --card: #ffffff; --text: #1d1c1a; --muted: #6b6862; --border: #e3e0da;
      --surface: #f2f0ec; --accent: #2f5bea; --accent-hover: #2449c4; --on-accent: #ffffff;
      --warn-bg: #fff6e0; --warn-border: #e5a50a; --warn-text: #5a3d00;
      --danger-bg: #fdeceb; --danger-border: #e5484d; --danger-text: #6e1b1b;
      --focus: 0 0 0 3px rgba(47, 91, 234, .35);
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #101012; --card: #19191c; --text: #ececef; --muted: #9b9ba3; --border: #2d2d33;
        --surface: #222227; --accent: #6683ff; --accent-hover: #8299ff; --on-accent: #0b0b0d;
        --warn-bg: #2b2310; --warn-border: #b7860b; --warn-text: #f4d58d;
        --danger-bg: #2d1516; --danger-border: #e5484d; --danger-text: #ffb8b8;
        --focus: 0 0 0 3px rgba(102, 131, 255, .45);
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 2rem 1rem;
      background: var(--bg); color: var(--text);
      font: 15px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      -webkit-font-smoothing: antialiased;
    }
    main {
      width: 100%; max-width: 27rem; background: var(--card); border: 1px solid var(--border);
      border-radius: 16px; padding: 2rem; box-shadow: 0 1px 2px rgba(0,0,0,.04), 0 12px 32px rgba(0,0,0,.07);
    }
    code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .8rem; overflow-wrap: anywhere; }
    .eyebrow { margin: 0 0 .4rem; font-size: .72rem; font-weight: 600; letter-spacing: .08em; text-transform: uppercase; color: var(--muted); }
    h1 { margin: 0; font-size: 1.4rem; line-height: 1.3; font-weight: 650; letter-spacing: -.01em; }
    .client-id { margin: .35rem 0 0; color: var(--muted); }
    h2 { margin: 1.75rem 0 .6rem; font-size: .72rem; font-weight: 600; letter-spacing: .08em; text-transform: uppercase; color: var(--muted); }
    .account { display: flex; align-items: center; gap: .75rem; margin-top: 1.5rem; padding: .7rem .85rem; background: var(--surface); border-radius: 12px; }
    .avatar { flex: none; width: 2.1rem; height: 2.1rem; border-radius: 50%; display: grid; place-items: center; background: var(--accent); color: var(--on-accent); font-weight: 650; }
    .account-text { flex: 1; min-width: 0; line-height: 1.3; }
    .account-text small { display: block; color: var(--muted); font-size: .78rem; }
    .account-text strong { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: 600; }
    .account form { margin: 0; }
    ul.permissions { list-style: none; margin: 0; padding: 0; border: 1px solid var(--border); border-radius: 12px; }
    ul.permissions li { position: relative; padding: .7rem .9rem .7rem 2.1rem; }
    ul.permissions li::before { content: ""; position: absolute; left: .95rem; top: 1.25rem; width: .4rem; height: .4rem; border-radius: 50%; background: var(--accent); }
    ul.permissions li + li { border-top: 1px solid var(--border); }
    details { margin-top: .6rem; color: var(--muted); font-size: .82rem; }
    summary { cursor: pointer; width: fit-content; }
    details code { display: block; margin-top: .4rem; padding: .6rem .7rem; background: var(--surface); border-radius: 8px; color: var(--text); }
    .warning { margin: 1.25rem 0 0; padding: .7rem .85rem; border: 1px solid var(--warn-border); border-left-width: 4px; border-radius: 10px; background: var(--warn-bg); color: var(--warn-text); font-size: .88rem; }
    .warning-danger, .error { border-color: var(--danger-border); background: var(--danger-bg); color: var(--danger-text); }
    .error { margin: 0 0 1rem; padding: .6rem .8rem; border: 1px solid var(--danger-border); border-radius: 10px; font-size: .88rem; }
    .badge { display: inline-block; margin-left: .3rem; padding: .05rem .4rem; border-radius: 6px; font-size: .7rem; font-weight: 600; vertical-align: .1em; }
    .badge-warning { background: var(--warn-bg); color: var(--warn-text); border: 1px solid var(--warn-border); }
    .badge-danger { background: var(--danger-bg); color: var(--danger-text); border: 1px solid var(--danger-border); }
    .authority-meta, .permission-set-meta { display: block; margin-top: .15rem; color: var(--muted); font-size: .8rem; }
    .unverified-handle { font-weight: 600; color: var(--warn-text); }
    .sign-in { margin-top: 1.75rem; }
    label.field { display: block; font-size: .85rem; font-weight: 600; }
    input[type="password"] {
      display: block; width: 100%; margin-top: .4rem; padding: .7rem .8rem; border: 1px solid var(--border); border-radius: 10px;
      background: var(--card); color: var(--text); font: inherit;
    }
    input[type="password"]:focus { outline: none; border-color: var(--accent); box-shadow: var(--focus); }
    label.remember { display: flex; align-items: center; gap: .5rem; margin-top: .8rem; color: var(--muted); font-size: .85rem; cursor: pointer; }
    input[type="checkbox"] { width: 1rem; height: 1rem; margin: 0; accent-color: var(--accent); }
    .actions { display: flex; gap: .6rem; margin-top: 1.75rem; }
    button {
      flex: 1; padding: .72rem 1rem; border: 1px solid var(--border); border-radius: 10px; background: transparent;
      color: var(--text); font: inherit; font-weight: 600; cursor: pointer; transition: background .15s, border-color .15s;
    }
    button:hover { background: var(--surface); }
    button:focus-visible { outline: none; box-shadow: var(--focus); }
    button.primary { background: var(--accent); border-color: var(--accent); color: var(--on-accent); }
    button.primary:hover { background: var(--accent-hover); border-color: var(--accent-hover); }
    button.link { flex: none; padding: .3rem .5rem; border: 0; color: var(--accent); font-size: .82rem; font-weight: 600; }
    @media (max-width: 30rem) { main { padding: 1.5rem 1.25rem; border-radius: 12px; } }
`;

function hiddenFields(view: ConsentPageView): string {
  return `<input type="hidden" name="request_uri" value="${htmlEscape(view.requestUri)}" />
      <input type="hidden" name="client_id" value="${htmlEscape(view.clientId)}" />
      <input type="hidden" name="csrf" value="${htmlEscape(view.csrf)}" />`;
}

function avatarInitial(handle: string): string {
  return htmlEscape((handle.match(/[A-Za-z0-9]/)?.[0] ?? '@').toUpperCase());
}

function renderAccount(view: ConsentPageView): string {
  const { signIn } = view;
  // Signing out is its own form: a submit button inside the consent form that
  // came before "Allow" would be the one Enter presses.
  const signOut = signIn.tag === 'signedIn'
    ? `<form method="post" action="/oauth/consent">
      ${hiddenFields(view)}
      <button class="link" name="decision" value="sign_out" type="submit">Sign out</button>
    </form>`
    : '';
  return `<div class="account">
    <div class="avatar" aria-hidden="true">${avatarInitial(signIn.handle)}</div>
    <div class="account-text">
      <small>${signIn.tag === 'signedIn' ? 'Signed in as' : 'Signing in as'}</small>
      <strong>@${htmlEscape(signIn.handle)}</strong>
    </div>
    ${signOut}
  </div>`;
}

function renderPasswordFields(signIn: ConsentSignIn): string {
  if (signIn.tag === 'signedIn') return '';
  const error = signIn.error ? `<p class="error" role="alert">${htmlEscape(signIn.error)}</p>` : '';
  return `<div class="sign-in">
      ${error}
      <label class="field" for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required autofocus />
      <label class="remember"><input name="remember" type="checkbox" value="on" checked /> Keep me signed in on this browser</label>
    </div>`;
}

export function renderConsentPage(view: ConsentPageView): string {
  const clientName = htmlEscape(view.clientName);
  const loopbackNotice = view.isLoopbackClient
    ? '<p class="warning">This app runs on your own computer. Its identity cannot be verified, so only continue if you started this sign-in yourself.</p>'
    : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize ${clientName}</title>
  <style>${STYLES}</style>
</head>
<body>
<main>
  <p class="eyebrow">Authorize access</p>
  <h1>${clientName} wants to use your account</h1>
  <p class="client-id mono">${htmlEscape(view.clientId)}</p>
  ${renderAccount(view)}
  ${loopbackNotice}
  ${view.universalSpaceWarningHtml}
  <h2>It will be able to</h2>
  <ul class="permissions">
    ${view.permissionItemsHtml}
  </ul>
  <details>
    <summary>Requested scope</summary>
    <code>${htmlEscape(view.scope)}</code>
  </details>
  <form method="post" action="/oauth/consent">
    ${hiddenFields(view)}
    ${renderPasswordFields(view.signIn)}
    <div class="actions">
      <button class="primary" name="decision" value="allow" type="submit">Allow</button>
      <button name="decision" value="deny" type="submit" formnovalidate>Deny</button>
    </div>
  </form>
</main>
</body>
</html>`;
}
