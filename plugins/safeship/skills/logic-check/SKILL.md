---
name: logic-check
description: Review an app's business rules for ways to cheat or abuse them, such as changed prices, reused coupons, double payments, skipped steps, race conditions, unlimited login attempts and unsafe uploads. Use when the user asks about payments, coupons, limits, abuse or business logic security.
argument-hint: "[folder or feature]"
---

# Logic check

Scope: `$ARGUMENTS` (if empty, the whole app).

Scanners cannot find these bugs, because the code works exactly as written: the rule itself can be cheated. The question for every action is: **what if someone does this out of order, twice at the same moment, with strange values, or ten thousand times?**

## 1. Write down the rules

Find every action that moves money or something of value, changes a status, sends a message, or proves who someone is. For each one, write the rule the business expects, such as "a coupon works once per customer" or "only paid orders ship". If a rule is unclear, ask the user or list it as an assumption. Do not guess silently.

## 2. Try to break each rule in the code

Read the code that enforces each rule, down to the database query, and check:

- **Values from the client**: price, total, discount, currency, status or user id that the server trusts instead of working out. Negative, zero, huge or fractional quantities.
- **Order of steps**: reaching a later step directly, such as confirming without paying, or changing an order after payment.
- **Doing it twice**: reusing a coupon, refund, invite or reset link. Webhooks delivered again.
- **Doing it at the same time**: read, check, then write without a transaction, row lock, unique constraint or conditional update.
- **Payment webhooks**: signature verified on the raw body, and amount, currency and order matched.
- **Login and account recovery**: attempt limits that cannot be avoided with a fake `X-Forwarded-For`. Reset tokens that are random, expire, work once, and are not returned in the response. Messages that reveal which emails exist. Old sessions ended after a password change. Password length checked on the server. No security questions with guessable answers.
- **Limits**: endpoints that cost money or send messages (AI calls, SMS, email), exports, and lists with no maximum size.
- **Uploads and links**: type and size checked on the server, file names that can escape the folder, uploads served as HTML from the main domain, and server-side requests to a URL the user chooses.
- **AI features**: a model that can call tools or see data beyond what the current user is allowed. Model output used in HTML, SQL or commands.

For each suspicion, look for a protection elsewhere, such as middleware or a database constraint, before you call it a problem.

## 3. Prove it (only if the user agrees)

Test only on localhost, or on a staging site the user confirms they own, with a test database and test payment keys. Use a handful of requests, never a flood: about 10 parallel requests show a race condition, and about 20 failed logins show a missing limit.

## 4. Report

Give the real problems first: file and line, the exact steps to cheat, what it costs the business, and the fix. Separate **proved by a request** from **found by reading code**. Then list each rule with its verdict, including rules you could not check. Offer to fix the problems and add a test for each one.
