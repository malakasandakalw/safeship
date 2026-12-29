---
name: access-check
description: Review every route, server action and database policy in an app for missing login or ownership checks (IDOR, broken access control, missing Supabase RLS), then optionally prove problems locally with two test users. Use when the user asks about permissions, authorization, or whether one user can see another user's data.
argument-hint: "[folder or feature]"
---

# Access check

Scope: `$ARGUMENTS` (if empty, the whole app).

Ordinary scanners miss these bugs, and they are common in AI-written apps. The question for every entry point is: **who can call this, and whose data can they touch?**

## 1. Review the code

List every entry point: API routes, server actions, GraphQL resolvers, RPC and webhook handlers, WebSocket events, file downloads, and database tables the browser reaches directly (Supabase, Firebase). Find them from the router and file layout, not from memory.

For each one, record:

| Entry point | Login checked on the server? | Ownership or role checked? | Where (file:line) | Verdict |
| --- | --- | --- | --- | --- |

Look especially for:
- An id from the URL or body used in a query with no owner or tenant filter.
- Checks that exist only in the UI, or only in middleware that does not match every route.
- Create or update calls that accept `role`, `userId`, `price` or `isAdmin` from the client.
- List, search and export endpoints that return everyone's rows.
- Supabase tables without row-level security, policies like `using (true)`, or a service-role key reachable from the browser. Open Firebase rules.
- Webhooks that do not verify a signature. Payment amounts taken from the client.

Follow the call into the function that runs the query before giving a verdict. If you could not check an entry point, mark it "not checked" and include it in the report.

## 2. Prove it (only if the user agrees)

Test only an app running on localhost, or a staging site the user confirms they own. Never production. Before starting, confirm that the app is not connected to a production database, and that its data is disposable.

Use two ordinary test users, A and B. As A, create a record. As B, try to read, change and delete it by id. Repeat the calls with no login. Test admin endpoints as an ordinary user. Clean up only the records you created.

## 3. Report

Give the real problems first, with file and line, what an attacker gets, and the fix. Separate **proved by a request** from **found by reading code**. Then show the full table, including entries that were not checked. Offer to fix the problems and add a test for each one.
