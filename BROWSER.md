# Why the in-app browser cannot use Proton Pass today

Hermes Desktop's preview / in-app browser is an Electron `<webview>`. OS and extension password managers (Proton Pass, 1Password, Bitwarden, iCloud Keychain) **cannot autofill** that surface. Hermes already documents this for its own login and bounces that flow to the **system** browser.

## Can the agent pull from `pass-cli` and type the form?

It could, but **must not** do it as a normal tool call.

If the model runs `pass-cli item view` (or any wrapper) and then `fill_input`, the password lands in:

- the conversation transcript
- session logs
- compression / memory
- possibly cron deliveries

That is a credential leak, not an integration.

## Safe design (future, not this plugin)

A **native** fill path that never shows the secret to the model:

1. User (or agent) asks to sign in on the current webview URL.
2. Native code runs `pass-cli item list` and matches by URL.
3. Desktop shows a confirm dialog: vault item title + username + URL. No password.
4. After confirm, main process reads the password and injects it via CDP / `<webview>` IPC.
5. The model only sees `{filled: true, item: "GitHub", username: "you"}`.

That belongs in `apps/desktop` + a user approval gate, not in a secret-source plugin.

Until then: open the site in Safari/Chrome where Proton Pass works, or copy-paste.
