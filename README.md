# hermes-protonpass

Standalone Hermes **secret-source plugin** for [Proton Pass CLI](https://github.com/protonpass/pass-cli).

It pulls **API keys** into Hermes env at process startup (`OPENAI_API_KEY`, etc.). It does **not** autofill the Desktop in-app browser, and it never puts vault login passwords into the model context.

Upstream Hermes will **reject** an in-tree Proton backend. Official policy: Bitwarden + 1Password are bundled; everything else (including Proton Pass) is a plugin.

## Install

```bash
brew install protonpass/tap/pass-cli   # or the official install script
pass-cli login                         # PAT or account login

git clone https://github.com/Schildkrote/hermes-protonpass.git ~/.hermes/plugins/protonpass
```

Then map keys in `~/.hermes/config.yaml`:

```yaml
secrets:
  protonpass:
    enabled: true
    env:
      OPENAI_API_KEY: "pass://Personal/OpenAI/password"
      ANTHROPIC_API_KEY: "pass://Personal/Anthropic/password"
```

Put the CLI token in `~/.hermes/.env` only:

```bash
PROTON_PASS_PERSONAL_ACCESS_TOKEN=pst_…::…
```

Restart Hermes / the gateway.

## Already works without this plugin

Hermes ships a generic **command helper**. If you only need a dotenv dump:

```yaml
secrets:
  command:
    enabled: true
    command: "pass-cli item view --vault-name Personal --item-title hermes-env --field notes"
```

The helper must print `KEY=VALUE` lines and must **not** prompt (3s timeout).

## Browser fill

Not in this plugin. See [BROWSER.md](./BROWSER.md).

## Tests

```bash
PYTHONPATH="$PWD:/path/to/hermes-agent" python -m pytest tests -q
```
