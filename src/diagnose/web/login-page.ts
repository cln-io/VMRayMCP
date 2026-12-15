/** The sign-in form of /diagnose: plain HTML, no script, a POST to /diagnose/login. Messages are fixed texts (escaped anyway). */
import { escapeHtml } from '../redact.js';

export function loginPage(opts: { tokenLogin: boolean; message?: string }): string {
  const msg = opts.message ? `<p class="login-msg" role="alert">${escapeHtml(opts.message)}</p>` : '';
  const form = opts.tokenLogin
    ? `<form method="post" action="/diagnose/login" class="login-form" autocomplete="off">
        <label for="token">Diagnose token</label>
        <input id="token" name="token" type="password" required minlength="32" maxlength="512" autofocus spellcheck="false">
        <button type="submit">Sign in</button>
      </form>
      <p class="muted">The token is VMRAY_MCP_DIAGNOSE_TOKEN. The session lasts 8 hours (60 minutes idle).</p>`
    : '<p>This server accepts only MCP access tokens of the diagnose user group, as <code>Authorization: Bearer</code> (CLI / curl). There is no browser sign-in.</p>';
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>vmray-mcp · diagnose · sign in</title>
<link rel="stylesheet" href="/diagnose/assets/diagnose.css">
</head>
<body class="login">
  <main class="login-box">
    <h1>vmray-mcp <span class="muted">diagnose</span></h1>
    ${msg}
    ${form}
  </main>
</body>
</html>
`;
}
