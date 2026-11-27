# Low-fidelity wireframes

These follow `docs/ui-ux-guide.md`: dark ink navigation, light surfaces, amber accent, and status always shown with a text label.

## App shell (built in M0)
```
┌──────────────┬──────────────────────────────────────────────────────────┐
│ APIShield    │ APIShield / Overview                 [Local environment] │
│              ├──────────────────────────────────────────────────────────┤
│ ▌Overview    │ Overview                                                 │
│  Projects  M1│ Platform status. …                                       │
│  API Defs  M2│ ┌ System status ───────────────────────────────────────┐ │
│  Envs      M3│ │ Database   [✓ Available]                             │ │
│  Scan Runs M4│ │ Checked 27/11/2026, 19:19:04 GMT                     │ │
│  Findings  M4│ └──────────────────────────────────────────────────────┘ │
│  Reports   M6│                                                          │
│  Settings  M1│                                                          │
└──────────────┴──────────────────────────────────────────────────────────┘
 < lg: sidebar hidden behind [Menu] toggle; single column
```

## Environment registration (M3)
```
Register environment
 Label            [ target-lab (vulnerable)      ]
 Base URL         [ http://target-lab:8000/vuln  ]
                  ✓ Host "target-lab" is on the configured allowlist
 ☐ I confirm I am authorised to send security test traffic to this host.
                                        [Cancel] [Register environment]
```

## Scan setup (M4)
```
New scan run · Environment: target-lab (vulnerable)  host: target-lab
 Profile    (•) Baseline  ( ) Authorization only
 Identities ☑ alice (user)  ☑ bob (user)  ☑ carol (admin)
 Budget     200 requests · concurrency 4 · timeout 5s/request, 5m/run
 Type the target host to confirm: [ target-lab ]        [Start scan]
```

## Finding detail (M4)
```
[HIGH] [Confidence: High] APS-BOLA-001 Object-level authorization bypass
GET /orders/{order_id} · Run #12 · 27 Nov 2026 19:30 UTC
 Summary | Evidence | Reproduction | Impact | Remediation | Verification
 Evidence (observed):  alice → GET /orders/bob-order-1 → 200 (body owner=bob)
 Inference:            any authenticated user can read any order by ID
```
