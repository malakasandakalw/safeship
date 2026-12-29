---
name: live-check
description: Check a running local or staging site with OWASP ZAP and Schemathesis for missing security headers, weak cookies, open CORS, exposed files, injection, and API endpoints that crash or skip login.
argument-hint: "<local or staging URL>"
disable-model-invocation: true
---

# Live check

Target: `$ARGUMENTS`

The script is `"${CLAUDE_PLUGIN_ROOT}/scripts/safeship.py"`. Run it with `python3`, or `python` on Windows. Docker must be running, because ZAP runs in a container (about 2 GB to download the first time).

## 1. Read-only check

Run `live <url>`. It opens pages like a visitor would and sends no attacks. If the target is not on this computer, the script asks for `--allow-host <name>`. Add it only after the user confirms that they own the site and that it is a staging site.

## 2. Active check (only if the user agrees)

`live <url> --active` sends real attack requests. It creates, changes and deletes data. Before running it:

- Confirm that the app uses a test database and test accounts for payments, email and SMS. Check the configuration by variable name, without printing values. If anything points to production, stop.
- The app should run in a container (or on a separate staging server), with no project or home folder mounted that matters. If the app has a file upload or command bug, the attack can overwrite any file that the app can write. If the app runs directly on this computer, tell the user about this risk and suggest Docker first.
- Run `install --live` once, which adds Schemathesis (needs Python 3.11+).
- Find the API description if there is one. FastAPI serves `/openapi.json`. Pass it as `--openapi /openapi.json`; without it, API inputs are not tested.
- To test pages behind a login, get a token for an ordinary **test** user and pass `--header "Authorization: Bearer <token>"` or `--header "Cookie: <name>=<value>"`.

It takes about `--minutes` (default 5) plus a few minutes, so run it in the background. Run only one live check at a time, with no other heavy work, because it uses up to 3 GB of memory. Exit code 2 means a check did not run: never describe that as clean.

## 3. Report

Read `.safeship/live-findings.json`. Look at how many URLs ZAP visited and how many API operations were tested: a very low number means the check saw little of the app, so say so.

Confirm each high and medium finding with one request of your own or by reading the code. Put real problems first, with the fix. Some findings do not matter on localhost, such as missing HTTPS headers: say these must be checked again on the real site after launch. Offer to fix the real ones.
