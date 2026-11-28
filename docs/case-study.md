# Case study: finding and verifying a BOLA flaw

All data here is synthetic and comes from the bundled target lab. The aim is to show the full loop: **attack → impact → mitigation → verification**, with the evidence APIShield produces at each step.

## Context
The lab exposes an orders API (`GET /orders`, `GET /orders/{order_id}`) behind bearer-token login. Alice and Bob are ordinary users with the same role. Each should see only their own orders.

## 1. Attack (what APIShield did)
An analyst imported the lab's OpenAPI document. The 8 operations were inventoried; the declared `servers` were recorded but never contacted. The analyst then registered the lab with a recorded authorisation, typed `target-lab` to confirm the target, and ran a scan.

Check **APS-BOLA-001** ran three requests:

| # | Identity | Request | Observed |
|---|---|---|---|
| 1 | Alice | `GET /orders` | 200; lists `o-alice-1`, `o-alice-2` |
| 2 | Alice | `GET /orders/o-alice-1` | 200; the owner can read it |
| 3 | **Bob** | `GET /orders/o-alice-1` | **200; response identical to Alice's** |

Evidence is stored redacted: tokens appear as `Bearer [REDACTED] (Bob)`, and the login requests aren't stored at all. The whole extended scan used **40 requests against a budget of 100**, and the lab's own request counter recorded exactly 40.

![Finding detail](screenshots/05-finding.png)

## 2. Impact
* **What was observed:** Bob read Alice's order by requesting its ID. That's object-level authorisation failure (OWASP API1:2023).
* **What it means:** the endpoint checks *that* the caller is authenticated but not *whose* object it is. With guessable or leaked IDs this covers every order, and the same pattern may apply to update and delete.
* **Business framing:** cross-customer disclosure of order data. That means privacy exposure, likely notification duties for real personal data, and lost customer trust. **Severity is high; confidence is high**, because the response was identical to the owner's.

## 3. Mitigation
The lab's `/fixed` mode shows the fix. The lookup now checks ownership, and a denial returns the same 404 as a missing object, so the existence of other users' orders isn't revealed:

```python
order = state().orders.get(order_id)
if order is None:
    raise HTTPException(404, "Order not found")
if order.owner != user.username and user.role != "admin":
    raise HTTPException(404, "Order not found")   # no existence oracle
```

In a real service, the ownership condition belongs in the query itself (`WHERE id = :id AND owner_id = :caller`), backed by a regression test that uses two users.

## 4. Verification
The same scan was run against the fixed target and compared with the original:

* APS-BOLA-001 on `GET /orders/{order_id}` **passed**: "cross-user request denied with HTTP 404".
* The comparison reported **5 resolved, 0 new, 0 still present, 0 not re-tested**. That covers BOLA plus the role-boundary, data-exposure, mass-assignment and rate-limit findings from the same extended scan. It also carried the warning that the runs targeted different environments.
* "Resolved" is only claimed because each check actually ran again and passed. A run cut short by its budget would have shown these findings as **not re-tested**, never as fixed. An automated test enforces this rule.

![Scan run with coverage](screenshots/04-scan-run.png)

## What this demonstrates
* **Safe test design:** an operator-controlled allowlist, typed target confirmation, request budgets checked against an independent counter, and read-only checks by default.
* **Evidence-led reporting:** observed facts are kept separate from inference, credentials are redacted, reproduction steps are included, and Markdown/JSON reports are generated from stored records.
* **Honest assurance:** coverage is explicit, skipped tests are never shown as passed, and a fix is verified only by a test that actually ran again.
