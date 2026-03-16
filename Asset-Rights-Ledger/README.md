# digital-ip-license-enforcement-protocol

A comprehensive on-chain protocol built in Clarity for the Stacks blockchain. It handles the full lifecycle of digital intellectual property rights: registering assets, defining reusable license templates, issuing and revoking user permissions, auditing access attempts, enforcing compliance violations, and automating penalty and account-suspension workflows across a decentralized IP rights ecosystem.

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Data Structures](#data-structures)
- [Constants and Configuration](#constants-and-configuration)
- [Public Functions](#public-functions)
- [Read-Only Functions](#read-only-functions)
- [Private Functions](#private-functions)
- [Error Codes](#error-codes)
- [Access Rights Model](#access-rights-model)
- [License Lifecycle](#license-lifecycle)
- [Enforcement and Compliance](#enforcement-and-compliance)
- [Security Considerations](#security-considerations)
- [Deployment Notes](#deployment-notes)

---

## Overview

This protocol provides a fully on-chain rights management system. Asset owners register their intellectual property, create license templates that define pricing and access terms, and issue those licenses to end users. The protocol tracks usage, enforces access permissions at the per-operation level, records violations, applies penalties, and can automatically suspend accounts that exceed a configurable violation threshold.

All enforcement actions are written to an immutable on-chain log, giving regulators, auditors, and counterparties a verifiable record of every action taken.

---

## Architecture

```
ip-asset-registry
    |
    +-- license-template-registry
            |
            +-- user-license-ledger
            |       |
            |       +-- access-permission-matrix
            |
            +-- user-compliance-ledger
            |
            +-- enforcement-log
```

The deployer registers assets and creates templates. Asset owners issue licenses to recipients. Access permissions are initialised per license. Violations are tracked per user, with automatic suspension once the threshold is reached.

---

## Data Structures

### ip-asset-registry

Stores every registered IP asset keyed by `asset-id`.

| Field | Type | Description |
|---|---|---|
| asset-owner | principal | Current owner of the asset |
| original-creator | principal | The tx-sender at registration time |
| asset-title | string-utf8 256 | Human-readable title |
| asset-description | string-utf8 512 | Full description |
| registration-block | uint | Stacks block height at registration |
| total-licenses-granted | uint | Running count of licenses issued |
| royalty-basis-points | uint | Royalty rate in basis points (max 10000) |
| is-asset-active | bool | Whether the asset is active |

### license-template-registry

Reusable license blueprints keyed by `template-id`.

| Field | Type | Description |
|---|---|---|
| template-category | uint | Category code (0-4) |
| template-title | string-utf8 128 | Template name |
| template-description | string-utf8 512 | Template details |
| license-price | uint | Price in microSTX |
| validity-duration-blocks | uint | License duration in blocks |
| max-usage-operations | uint | Maximum allowed operations (0 = unlimited) |
| permitted-access-rights | list 10 uint | Access right codes granted |
| geo-blocked-countries | list 20 string-ascii 3 | ISO country codes blocked |
| commercial-use-permitted | bool | Whether commercial use is allowed |
| sublicensing-permitted | bool | Whether the licensee can sublicense |
| modification-permitted | bool | Whether the licensee can modify the asset |
| attribution-required | bool | Whether attribution must be given |
| template-author | principal | Creator of the template |
| is-template-active | bool | Whether the template can be used |

### user-license-ledger

Tracks each active or historical license keyed by `{ asset-id, license-holder, template-id }`.

| Field | Type | Description |
|---|---|---|
| grant-block | uint | Block height when issued |
| expiry-block | uint | Block height when it expires (0 = no expiry) |
| payment-amount | uint | Price paid at issuance |
| operations-used | uint | Cumulative operations consumed |
| operations-quota | uint | Maximum operations allowed |
| license-status | uint | 0 = active, 2 = suspended, 3 = revoked |
| geo-restrictions | list 20 string-ascii 3 | Blocked countries inherited from template |
| supplemental-terms | optional string-utf8 512 | Additional terms attached at issuance |
| last-activity-block | uint | Block height of last operation |
| total-penalties-accrued | uint | Running total of penalties applied |

### access-permission-matrix

Fine-grained permission flags for each access right within a template, keyed by `{ asset-id, template-id, access-right }`.

| Field | Type | Description |
|---|---|---|
| permission-granted | bool | Whether the right is granted |
| pay-per-use | bool | Whether each use incurs a fee |
| per-use-fee | uint | Fee per operation in microSTX |
| daily-operation-limit | uint | Max operations per day |
| geo-restrictions-apply | bool | Whether geo-blocking applies |
| compliance-check-required | bool | Whether compliance must be verified |

### user-compliance-ledger

Compliance and reputation record per user, keyed by `{ user }`.

| Field | Type | Description |
|---|---|---|
| violation-count | uint | Total violations recorded |
| last-violation-block | uint | Block height of the last violation |
| lifetime-suspensions | uint | Total times the account has been suspended |
| is-suspended | bool | Current suspension status |
| suspension-lift-block | uint | Block height when suspension ends |
| reputation-score | uint | Score starting at 1000, decremented on violations |
| active-license-count | uint | Number of active licenses held |

### enforcement-log

Immutable record of every enforcement action, keyed by `{ log-entry-id }`.

| Field | Type | Description |
|---|---|---|
| affected-asset-id | uint | The asset involved |
| offending-user | principal | The user who was the subject of enforcement |
| violated-access-right | uint | The access right in question |
| enforcement-action | string-ascii 32 | Label for the action taken |
| violation-description | string-utf8 256 | Human-readable description |
| penalty-amount | uint | Penalty applied in microSTX |
| enforcement-block | uint | Block height of the action |
| enforcing-principal | principal | Who initiated the enforcement |

---

## Constants and Configuration

### Protocol-Wide Safety Bounds

| Constant | Value | Description |
|---|---|---|
| max-allowed-license-price | 1,000,000,000 | Maximum price in microSTX |
| max-allowed-license-duration-blocks | 525,600 | Approximately one year of blocks |
| max-allowed-usage-operations | 1,000,000 | Maximum operations per license |
| max-allowed-penalty-amount | 10,000,000 | Maximum penalty in microSTX |
| max-allowed-threshold-value | 100 | Maximum suspension threshold |
| default-suspension-duration-blocks | 14,400 | Approximately ten days |
| max-access-right-value | 5 | Upper bound for access right codes |
| license-type-subscription | 4 | Upper bound for template category codes |

### Mutable Protocol Variables

| Variable | Default | Description |
|---|---|---|
| enforcement-active | true | Global toggle for the enforcement engine |
| base-violation-penalty | 100 | Base penalty applied per violation |
| violations-to-trigger-suspension | 5 | Violations required to auto-suspend |

---

## Public Functions

### register-ip-asset

Registers a new IP asset on-chain. Can be called by the protocol deployer or by the intended asset owner directly.

**Parameters**

| Name | Type | Notes |
|---|---|---|
| asset-id | uint | Must be greater than zero |
| asset-owner | principal | The owner of the asset |
| title | string-utf8 256 | Must be non-empty |
| description | string-utf8 512 | Can be empty |
| royalty-bps | uint | Basis points, max 10000 |

**Returns** `(ok true)` on success.

**Authorization** Caller must be the deployer or the specified asset owner.

---

### create-license-template

Creates a reusable license template. Only the protocol deployer may call this function.

**Parameters**

| Name | Type | Notes |
|---|---|---|
| category | uint | 0 to 4 inclusive |
| title | string-utf8 128 | Must be non-empty |
| description | string-utf8 512 | Can be empty |
| price | uint | Max 1,000,000,000 |
| duration-blocks | uint | Max 525,600 blocks |
| usage-limit | uint | Max 1,000,000; use 0 for unlimited |
| access-rights | list 10 uint | At least one entry required; values 0-5 |
| geo-blocked-countries | list 20 string-ascii 3 | ISO 3-character country codes |
| allow-commercial | bool | Commercial use flag |
| allow-sublicense | bool | Sublicensing flag |
| allow-modification | bool | Modification flag |
| require-attribution | bool | Attribution requirement flag |

**Returns** `(ok template-id)` where `template-id` is the auto-incremented ID of the new template.

---

### issue-license

Issues a license to a recipient for a specific asset, based on a template. Optionally accepts a duration override and supplemental terms.

**Parameters**

| Name | Type | Notes |
|---|---|---|
| asset-id | uint | Must exist in the registry |
| recipient | principal | Cannot be the deployer |
| template-id | uint | Must exist and be active |
| override-duration | optional uint | If provided, must not exceed 525,600 blocks |
| supplemental-terms | optional string-utf8 512 | Additional terms for this issuance |

**Returns** `(ok true)` on success.

**Authorization** Caller must be the asset owner.

**Side Effects**
- Writes an entry to `user-license-ledger`
- Initialises up to ten access permission entries in `access-permission-matrix`
- Increments `total-licenses-granted` on the asset record

---

### revoke-license

Permanently revokes a user's license and appends a record to the enforcement log.

**Parameters**

| Name | Type | Notes |
|---|---|---|
| asset-id | uint | Must exist |
| license-holder | principal | The license holder; cannot be the deployer |
| template-id | uint | Must exist |
| reason | string-utf8 256 | Must be non-empty |

**Returns** `(ok true)` on success.

**Authorization** Caller must be the asset owner.

---

### suspend-license

Temporarily suspends a user's license for a specified block window.

**Parameters**

| Name | Type | Notes |
|---|---|---|
| asset-id | uint | Must exist |
| license-holder | principal | The license holder; cannot be the deployer |
| template-id | uint | Must exist |
| suspension-window | uint | Max 525,600 blocks |
| reason | string-utf8 256 | Must be non-empty |

**Returns** `(ok true)` on success.

**Authorization** Caller must be the asset owner.

---

### record-compliance-violation

Records a compliance violation against a user. Reduces their reputation score by 50 points per violation and triggers automatic account suspension if the violation count reaches the configured threshold.

**Parameters**

| Name | Type | Notes |
|---|---|---|
| offender | principal | Cannot be the deployer |
| asset-id | uint | Must be valid |
| access-right | uint | Must be 0-5 |
| description | string-utf8 256 | Must be non-empty |

**Returns** `(ok updated-violations)` — the new cumulative violation count.

**Authorization** Only the protocol deployer may call this function.

**Suspension Logic** If `updated-violations >= violations-to-trigger-suspension`, the account is suspended for `default-suspension-duration-blocks` blocks and `lifetime-suspensions` is incremented.

---

### set-enforcement-active

Enables or disables the protocol-wide enforcement engine.

**Parameters** `active bool`

**Authorization** Protocol deployer only.

---

### set-base-penalty

Updates the base penalty amount applied when a violation is recorded.

**Parameters** `penalty uint` — must not exceed `max-allowed-penalty-amount`.

**Authorization** Protocol deployer only.

---

### set-suspension-threshold

Updates the number of violations required to automatically trigger an account suspension.

**Parameters** `threshold uint` — must be between 1 and 100 inclusive.

**Authorization** Protocol deployer only.

---

## Read-Only Functions

| Function | Parameters | Returns |
|---|---|---|
| get-asset-record | asset-id uint | Optional asset record |
| get-template-record | template-id uint | Optional template record |
| get-license-record | asset-id uint, holder principal, template-id uint | Optional license record |
| get-permission-record | asset-id uint, template-id uint, access-right uint | Optional permission record |
| get-compliance-profile | user principal | Optional compliance record |
| get-enforcement-log-entry | entry-id uint | Optional enforcement log entry |
| get-protocol-config | — | Snapshot of all mutable protocol variables |
| check-authorization | asset-id uint, user principal, template-id uint, access-right uint | bool |

### check-authorization Logic

Returns `true` only if all four conditions hold:

1. The license is active and not expired.
2. The user has remaining usage quota.
3. The user is not currently suspended.
4. The specific access right has `permission-granted = true` in the access permission matrix.

---

## Private Functions

| Function | Purpose |
|---|---|
| current-block | Returns `stacks-block-height` |
| is-non-empty-title | Validates a utf8-256 string has length > 0 |
| is-valid-description | Validates a utf8-512 string has length >= 0 |
| is-not-deployer | Returns true if the address is not the protocol deployer |
| is-valid-country-list | Validates the list does not exceed 20 entries |
| is-valid-price | Validates price does not exceed the ceiling |
| is-valid-duration | Validates block count does not exceed the maximum |
| is-valid-usage-limit | Validates usage count does not exceed the ceiling |
| is-valid-penalty | Validates penalty does not exceed the maximum |
| is-valid-threshold | Validates value is between 1 and 100 |
| is-valid-asset-id | Validates asset-id is greater than zero |
| is-valid-template-id | Validates template-id is greater than zero |
| is-valid-access-right | Validates access-right is between 0 and 5 |
| resolve-license-duration | Validates and resolves the optional duration override |
| is-license-active | Returns true if the license status is active and not expired |
| has-remaining-quota | Returns true if the user has not exhausted their operation quota |
| trigger-account-suspension | Marks a user as suspended for the default suspension window |
| append-enforcement-record | Appends an entry to the enforcement log and increments the log counter |
| initialize-access-permissions | Writes up to ten access permission entries for a newly issued license |

---

## Error Codes

| Constant | Code | Meaning |
|---|---|---|
| ERR-UNAUTHORIZED-ACCESS | u2000 | Caller is not permitted to perform this action |
| ERR-ASSET-NOT-FOUND | u2001 | No asset or license record found for the given key |
| ERR-INVALID-LICENSE-TYPE | u2006 | Template category is out of range or the template is inactive |
| ERR-INVALID-OPERATION | u2009 | The operation is not permitted, e.g., royalty basis points > 10000 |
| ERR-INVALID-INPUT-PARAMETER | u2013 | A supplied parameter failed range or format validation |

---

## Access Rights Model

Access rights are represented as `uint` values in the range `0` to `5`. Templates specify a list of up to ten permitted access rights. When a license is issued, each right in that list is written to the `access-permission-matrix` with `permission-granted = true`.

The meaning of each code is defined off-chain by the asset owner. A typical mapping might be:

| Code | Example Meaning |
|---|---|
| 0 | Read |
| 1 | Download |
| 2 | Stream |
| 3 | Print |
| 4 | Distribute |
| 5 | Modify |

---

## License Lifecycle

```
Issued (status 0 = active)
        |
        +--[ asset-owner calls suspend-license ]---> Suspended (status 2)
        |
        +--[ asset-owner calls revoke-license ]----> Revoked (status 3)
        |
        +--[ expiry-block reached ]----------------> Expired (checked at query time)
```

A suspended license retains its record and can be queried. A revoked license is permanently ineligible for use. Expiry is evaluated dynamically in `is-license-active` and does not require a separate transaction.

---

## Enforcement and Compliance

Violations are recorded by the protocol deployer via `record-compliance-violation`. Each violation:

- Increments the user's `violation-count`.
- Reduces `reputation-score` by 50 (floor of 0).
- Applies the current `base-violation-penalty`.
- Appends an immutable entry to the `enforcement-log`.
- Triggers `trigger-account-suspension` if `violation-count >= violations-to-trigger-suspension`.

Account suspension is time-limited. The suspended user's profile records `suspension-lift-block = current-block + 14400`. Downstream consumers must check `is-suspended` and compare against `suspension-lift-block` to determine if the suspension window has elapsed, as the contract does not auto-clear the flag.

---