---
name: setup
description: Protect the current project by adding a pre-commit secret check and a GitHub Actions security scan.
argument-hint: "[folder]"
disable-model-invocation: true
---

# Set up a project

Folder: `$ARGUMENTS` (if empty, the current project).

The script is `"${CLAUDE_PLUGIN_ROOT}/scripts/safeship.py"`. Run it with `python3`, or `python` on Windows.

1. Run `doctor`, and `install` if a scanner is missing.
2. Tell the user what `init` adds, and leave out CI with `--no-ci` if they do not use GitHub:
   - a git pre-commit hook on this computer that blocks commits containing secrets
   - `.github/safeship.py` and `.github/workflows/safeship.yml`, which scan pull requests, pushes to main and once a week
3. Run `init <folder>`. It never overwrites existing files. If it reports SKIPPED, read the existing file and suggest how to combine them.
4. Run `scan <folder>`. Existing critical or high findings will make the GitHub check fail, so suggest going through them with `/safeship:scan` first.
5. Do not commit or push unless the user asks.
