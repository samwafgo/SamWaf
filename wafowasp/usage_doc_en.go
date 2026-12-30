package wafowasp

const usageDocMDEn = `# OWASP Rule Management Guide

This page explains how to manage OWASP CRS rules in the SamWaf admin panel: disable/override individual rules, tune global thresholds, perform online upgrades, and verify changes in the sandbox.

## 1. How It Works

- SamWaf integrates [Coraza WAF](https://github.com/corazawaf/coraza) + **OWASP ModSecurity Core Rule Set (CRS)**.
- CRS uses a **scoring model**: each rule hit adds points to tx.anomaly_score based on its severity; the request is blocked once the accumulated score reaches the threshold.
- Defaults: paranoia-level=1, threshold=7 (SamWaf raises the official default of 5 to 7 to reduce the chance of a single rule blocking a request directly).

## 2. Directory Layout and Three-Layer Strategy

The three layers are applied in the following load order:

    Layer 1 (baseline, upstream CRS, replaced as a whole during online upgrades)
      data/owasp/coreruleset/rules/*.conf

    Layer 2 (SamWaf official layer, updated with SamWaf releases)
      data/owasp/samwaf/samwaf_base.json           ← Layer 2 configuration persistence source
      data/owasp/samwaf/before/00-samwaf-base.conf ← numeric variables (paranoia/threshold, generated from samwaf_base.json)
      data/owasp/samwaf/before/*.conf              ← string/list variables
      data/owasp/samwaf/after/*.conf               ← additional detection rules

    Layer 3 (user customization layer, never overwritten by any upgrade)
      data/owasp/overrides/05-user-vars.conf
      data/owasp/overrides/10-disabled-rules.conf
      data/owasp/overrides/20-custom-rules.conf
      data/owasp/overrides/override_registry.json

| Path | Layer | Purpose |
| --- | --- | --- |
| data/owasp/coraza.conf | — | Coraza base configuration (do not edit directly) |
| data/owasp/coreruleset/ | **1** | Official rule baseline (replaced as a whole on CRS online upgrade) |
| samwaf/samwaf_base.json | **2** | Layer 2 configuration source (written by the admin API) |
| samwaf/before/00-samwaf-base.conf | **2** | SamWaf default tx.* numeric variables (generated from samwaf_base.json) |
| samwaf/before/*.conf | **2** | SamWaf string/list variables (allowed_methods, etc.) |
| samwaf/after/*.conf | **2** | SamWaf additional detection rules |
| overrides/05-user-vars.conf | **3** | User-overridden tx.* variables (take precedence over Layer 2) |
| overrides/10-disabled-rules.conf | **3** | Rules disabled by ID (SecRuleRemoveById) |
| overrides/20-custom-rules.conf | **3** | Rules overridden by the user |
| overrides/override_registry.json | **3** | Metadata: which IDs have been changed |

Load order: coraza.conf → crs-setup.conf → samwaf/before/*.conf (including 00-samwaf-base.conf) → overrides/05-user-vars.conf → coreruleset/rules/*.conf → samwaf/after/*.conf → overrides/10-disabled-rules.conf → overrides/20-custom-rules.conf

tx.* variables must be set before rules/*.conf: CRS rule 901160 only writes default values when a variable is not already set.

## 3. False-Positive Handling Ladder

When a false positive occurs in production, investigate in this order:

1. **First evaluate in observe mode (DetectionOnly)**: in "Global Tuning", set rule_engine to DetectionOnly; production only logs and does not block. Run for 24h to see which rules produce frequent false positives.
2. **Raise the total threshold**: increase inbound_anomaly_score_threshold from 7 to 10 or higher; do not go below 3, because even a legitimate request may trigger a block at very low values.
3. **Disable a single rule**: search for the corresponding ID in "Rule Management" and check Disable; the admin panel appends SecRuleRemoveById to overrides/10-disabled-rules.conf, and it takes effect after hot reload.
4. **Override a single rule**: for rules where only the action or some matching conditions need changing, use the "Edit" feature. The result is saved to overrides/20-custom-rules.conf while the original file stays untouched.
5. **Disable OWASP as a whole only as a last resort**: set enable_owasp=0 or rule_engine=Off.

## 4. Online Upgrades

- Update source: SamWaf's own service
- Flow: check version → download zip → verify sha256 → merge (preserving user changes) → hot reload
- User disables or overrides on any rule **are not lost during upgrades**, because the merge stage compares override_registry.json.

## 5. Sandbox Verification

Under "Test Sandbox" you can construct a request (method/url/headers/body) and inspect matched rules and the accumulated score in real time. Typical cases:

- A normal GET /: should produce 0 hits.
- GET /?id=1%27%20OR%201=1: should hit the 942xxx SQLi rule family.
- POST with body containing <script>alert(1)</script>: should hit the 941xxx XSS rule family.

## 6. Performance Notes

- Debug logging makes SamWaf additionally collect all Coraza variables and raises RSS. Keep it off in production.
- Large request bodies (> 13MB) are truncated by SecRequestBodyLimit before inspection and are not kept fully in memory.

## 7. FAQ

1. **Hits in the sandbox but not in production?** Usually a paranoia-level or threshold difference: make sure tuning matches on both sides.
2. **More rules after an upgrade?** That is normal. CRS adds rules across releases. To lock the version, create data/owasp/lock.txt.
3. **Disabled an important rule by mistake?** Click "Restore" in Rule Management; the ID is removed from the registry and official behavior returns after hot reload.
`
