# Release sign-off: boomi-erp-order-to-invoice-synthetic

Verdict: **HOLD_REGRESSION_DETECTED** (5/8 checks pass)

Every Boomi execution below reported COMPLETE. The money says otherwise:

- SO-5103: expected $1,245.00, target holds $2,490.00 (+1,245.00). duplicate apply: applied 2x after 1 retry, expected 1x
- SO-5104: expected $873.40, target holds $791.20 (-82.20). stale revision: target holds rev 6, source is rev 7
- SO-5106: expected $1,173.83, target holds $1,173.82 (-0.01). rounding drift: tax 1110*0.0575 should round half-up to 63.83
