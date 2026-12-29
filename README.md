# safeship

Free security checks for apps built with Claude Code. Install it once, and it works in every project you open, in VS Code or the terminal.

AI-written apps ship fast, and often with the same problems: leaked keys, vulnerable packages, and pages where one user can open another user's data. safeship runs trusted open-source scanners, then has Claude read the code to separate real problems from false alarms.

## Install

In the VS Code extension, type `/plugins`, add the marketplace `malakasandakalw/safeship`, and install **safeship** for your user. Or paste this into your browser's address bar:

```text
vscode://anthropic.claude-code/install-plugin?plugin=safeship&marketplace=malakasandakalw/safeship
```

In a terminal:

```bash
claude plugin marketplace add malakasandakalw/safeship
claude plugin install safeship@safeship
```

You need Python 3.10+ and Git. The first scan downloads the scanners into `~/.safeship`.

## Commands

| Command | What it does | Cost |
| --- | --- | --- |
| `/safeship:scan` | Finds leaked secrets, risky code and vulnerable packages, then explains which are real | Scanners are free; Claude's review uses your normal plan |
| `/safeship:access-check` | Checks every route for missing login and ownership checks, and can prove problems with two test users | Your normal plan |
| `/safeship:setup` | Adds a pre-commit secret check and a GitHub Actions scan to a project | Free |
| `/safeship:pentest` | Attacks a **local or staging** copy with Shannon, an AI pentester | About $25 to $75 of AI usage per run reported by users, or your Claude plan's limits |

A good routine: `setup` when you start a project, `scan` and `access-check` before each release, and `pentest` before a public launch.

## What it uses

| Tool | Checks | License |
| --- | --- | --- |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Secrets in code and git history | MIT |
| [Semgrep CE](https://github.com/semgrep/semgrep) | Risky code patterns | LGPL-2.1; its rules have [their own license](https://semgrep.dev/legal/rules-license) |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Packages with known vulnerabilities | Apache-2.0 |
| [Shannon](https://github.com/KeygraphHQ/shannon) (optional) | Real attacks on a running app | AGPL-3.0 |

safeship downloads these tools from their publishers and does not include them. Versions are pinned, and the Gitleaks and OSV-Scanner downloads are checked against known checksums.

Anthropic's own plugins go well with it: `security-guidance` warns while Claude writes code, and `claude-security` does a deep review of a whole codebase.

## Without Claude

The script works by itself, for example in CI:

```bash
python3 plugins/safeship/scripts/safeship.py install
python3 plugins/safeship/scripts/safeship.py scan /path/to/app --fail-on high
```

Exit code 0 means nothing at or above the chosen level, 1 means findings, and 2 means a check did not run, so the result is incomplete.

To accept a false alarm, add its id and a reason to `safeship-ignore.txt` in your project:

```text
3f9a1c02be77  # test key from the vendor's documentation
```

## Privacy

- The scanners run on your computer and do not upload your source code. OSV-Scanner sends package names and versions to public vulnerability databases. Semgrep downloads its rules, with metrics turned off.
- When Claude reviews findings, it reads your code as it does in any Claude Code session. Shannon sends code to the AI provider you choose.
- Reports go into `.safeship/`, which git ignores, and secret values are hidden in them.

## Limits

A scan with no findings does not mean an app is secure. Scanners miss logic bugs, and AI reviews can miss things or differ between runs. For apps that handle payments or sensitive data, also get a professional pentest.

Test only apps that you own or have permission to test.

Semgrep has no prebuilt package for Intel Macs, so the code check may not install there.

## Development

```bash
python3 plugins/safeship/scripts/safeship.py install
cd tests && python3 -m unittest -v
```

MIT licensed.
