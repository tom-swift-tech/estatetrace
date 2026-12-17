# Network Exposure Review Findings

Review scope: `b5dcbe2` and `af44297` on `origin/main` (the commits after
`4b64c9e`), reviewed on 2026-12-17. Both findings were rechecked after merging
`origin/main` into `port/base` and remain unresolved.

## 1. Tracked-only scans skip the DEV/PAYG exclusion

**Severity:** Medium
**Location:** [`crates/estatetrace/src/network.rs`](../crates/estatetrace/src/network.rs#L84)

When a scan uses tracked subscriptions, the subscription IDs are returned
without applying the `include_dev_and_payg` filter. The all-accessible
subscriptions path does apply that filter.

**Impact:** With `include_dev_and_payg` disabled, tracked Visual Studio,
Developer/DevTest, and Pay-As-You-Go subscriptions can still be scanned.

**Suggested fix:** Apply the DEV/PAYG exclusion consistently to both
subscription-selection paths, and cover tracked-only scans with a regression
test.

## 2. Empty App Service restrictions can be classified as internal-only

**Severity:** Medium
**Location:** [`crates/estatetrace-core/src/network_acl.rs`](../crates/estatetrace-core/src/network_acl.rs#L770)

For an App Service with an empty `ipSecurityRestrictions` list and no
`ipSecurityRestrictionsDefaultAction`, the default action remains unset. With
no allow rules to evaluate, the resource can be classified as `InternalOnly`
instead of public/unrestricted.

**Impact:** Network exposure reporting can understate the exposure of App
Services whose restrictions are empty.

**Suggested fix:** Treat an empty restriction list as default-allow when no
default-action property is present, and add a regression test for that case.
