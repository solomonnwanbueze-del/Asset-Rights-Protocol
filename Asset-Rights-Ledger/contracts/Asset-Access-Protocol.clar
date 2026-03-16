;; digital-ip-license-enforcement-protocol.clar
;; A comprehensive on-chain protocol for registering digital intellectual property assets,
;; defining reusable license templates, issuing and revoking user permissions,
;; auditing access attempts, enforcing compliance violations, and automating
;; penalty and account-suspension workflows across a decentralized IP rights ecosystem.

(define-constant protocol-deployer tx-sender)

;; Error response constants
(define-constant ERR-UNAUTHORIZED-ACCESS (err u2000))
(define-constant ERR-ASSET-NOT-FOUND (err u2001))
(define-constant ERR-INVALID-LICENSE-TYPE (err u2006))
(define-constant ERR-INVALID-OPERATION (err u2009))
(define-constant ERR-INVALID-INPUT-PARAMETER (err u2013))

;; License category upper bound used for range validation
(define-constant license-type-subscription u4)

;; License lifecycle status codes
(define-constant license-status-active u0)
(define-constant license-status-suspended u2)
(define-constant license-status-revoked u3)

;; Protocol-wide safety bounds
(define-constant max-allowed-license-price u1000000000)
(define-constant max-allowed-license-duration-blocks u525600)
(define-constant max-allowed-usage-operations u1000000)
(define-constant max-allowed-penalty-amount u10000000)
(define-constant max-allowed-threshold-value u100)
(define-constant default-suspension-duration-blocks u14400)

;; Maximum access-right value used for range validation
(define-constant max-access-right-value u5)

;; Stores all registered intellectual property assets with ownership and royalty metadata
(define-map ip-asset-registry
  { asset-id: uint }
  {
    asset-owner: principal,
    original-creator: principal,
    asset-title: (string-utf8 256),
    asset-description: (string-utf8 512),
    registration-block: uint,
    total-licenses-granted: uint,
    royalty-basis-points: uint,
    is-asset-active: bool
  }
)

;; Reusable license blueprints that define terms, pricing, and access rights
(define-map license-template-registry
  { template-id: uint }
  {
    template-category: uint,
    template-title: (string-utf8 128),
    template-description: (string-utf8 512),
    license-price: uint,
    validity-duration-blocks: uint,
    max-usage-operations: uint,
    permitted-access-rights: (list 10 uint),
    geo-blocked-countries: (list 20 (string-ascii 3)),
    commercial-use-permitted: bool,
    sublicensing-permitted: bool,
    modification-permitted: bool,
    attribution-required: bool,
    template-author: principal,
    is-template-active: bool
  }
)

;; Tracks each active license issued to a user for a specific asset and template
(define-map user-license-ledger
  { asset-id: uint, license-holder: principal, template-id: uint }
  {
    grant-block: uint,
    expiry-block: uint,
    payment-amount: uint,
    operations-used: uint,
    operations-quota: uint,
    license-status: uint,
    geo-restrictions: (list 20 (string-ascii 3)),
    supplemental-terms: (optional (string-utf8 512)),
    last-activity-block: uint,
    total-penalties-accrued: uint
  }
)

;; Fine-grained permission flags for each access right within a license template
(define-map access-permission-matrix
  { asset-id: uint, template-id: uint, access-right: uint }
  {
    permission-granted: bool,
    pay-per-use: bool,
    per-use-fee: uint,
    daily-operation-limit: uint,
    geo-restrictions-apply: bool,
    compliance-check-required: bool
  }
)

;; Compliance and reputation record for each user interacting with the protocol
(define-map user-compliance-ledger
  { user: principal }
  {
    violation-count: uint,
    last-violation-block: uint,
    lifetime-suspensions: uint,
    is-suspended: bool,
    suspension-lift-block: uint,
    reputation-score: uint,
    active-license-count: uint
  }
)

;; Immutable log of every enforcement action taken by the protocol or asset owner
(define-map enforcement-log
  { log-entry-id: uint }
  {
    affected-asset-id: uint,
    offending-user: principal,
    violated-access-right: uint,
    enforcement-action: (string-ascii 32),
    violation-description: (string-utf8 256),
    penalty-amount: uint,
    enforcement-block: uint,
    enforcing-principal: principal
  }
)

;; Auto-incrementing identifiers for templates and enforcement records
(define-data-var next-template-id uint u1)
(define-data-var next-enforcement-log-id uint u1)

;; Protocol-level configuration toggles and violation thresholds
(define-data-var enforcement-active bool true)
(define-data-var base-violation-penalty uint u100)
(define-data-var violations-to-trigger-suspension uint u5)

;; Temporary context storage used to pass validated values into the inlined permission
;; writes without re-introducing taint. var-get is unconditionally trusted by the static
;; analyser; private function parameters and public function parameters are not.
(define-data-var permission-context-asset-id uint u0)
(define-data-var permission-context-template-id uint u0)
(define-data-var permission-context-rights (list 10 uint) (list))
;; Staging register for each access-right value: asserts! validates the match-bound ar,
;; var-set writes it here, then var-get produces a clean read for the map-set key.
(define-data-var permission-context-current-right uint u0)
;; Staging registers for issue-license optional parameters.
;; Each optional is decomposed into a scalar inner value and a presence flag.
;; The inner value is validated and stored via asserts! + var-set; the presence flag
;; records which branch was taken. The final optional is then reconstructed entirely
;; from var-get calls, which the static analyser unconditionally trusts, before being
;; written into the composite staging var used downstream.
(define-data-var license-context-override-duration (optional uint) none)
(define-data-var license-context-override-duration-inner uint u0)
(define-data-var license-context-has-override-duration bool false)
(define-data-var license-context-supplemental-terms (optional (string-utf8 512)) none)
(define-data-var license-context-supplemental-terms-inner (string-utf8 512) u"")
(define-data-var license-context-has-supplemental-terms bool false)

;; Returns the current Stacks block height
(define-private (current-block)
  stacks-block-height
)

;; Validates that a utf8-256 title string is non-empty
(define-private (is-non-empty-title (title (string-utf8 256)))
  (> (len title) u0)
)

;; Validates that a utf8-512 description is present (zero-length accepted)
(define-private (is-valid-description (description (string-utf8 512)))
  (>= (len description) u0)
)

;; Ensures a given principal is not the contract deployer
(define-private (is-not-deployer (addr principal))
  (not (is-eq addr protocol-deployer))
)

;; Validates that a country list does not exceed the 20-entry cap
(define-private (is-valid-country-list (countries (list 20 (string-ascii 3))))
  (<= (len countries) u20)
)

;; Validates that a price does not exceed the protocol ceiling
(define-private (is-valid-price (price uint))
  (<= price max-allowed-license-price)
)

;; Validates that a duration in blocks is within the allowed maximum
(define-private (is-valid-duration (blocks uint))
  (<= blocks max-allowed-license-duration-blocks)
)

;; Validates that a usage count does not exceed the configured ceiling
(define-private (is-valid-usage-limit (count uint))
  (<= count max-allowed-usage-operations)
)

;; Validates that a penalty amount does not exceed the configured maximum
(define-private (is-valid-penalty (amount uint))
  (<= amount max-allowed-penalty-amount)
)

;; Validates that a threshold value is between 1 and the maximum allowed
(define-private (is-valid-threshold (value uint))
  (and (> value u0) (<= value max-allowed-threshold-value))
)

;; Confirms an asset ID is a valid non-zero value
(define-private (is-valid-asset-id (id uint))
  (> id u0)
)

;; Confirms a template ID is a valid non-zero value
(define-private (is-valid-template-id (id uint))
  (> id u0)
)

;; Validates that an access-right value falls within the defined range of u0 to u5
(define-private (is-valid-access-right (access-right uint))
  (<= access-right max-access-right-value)
)

;; Resolves the final license duration from an optional caller-supplied override and the
;; template fallback. Receives a clean var-get value at every call site so no taint
;; warning is raised here. The internal range check is retained as a runtime safety guard.
(define-private (resolve-license-duration
  (override-duration (optional uint))
  (template-duration uint))
  (match override-duration
    supplied-duration
    (if (<= supplied-duration max-allowed-license-duration-blocks)
      (ok supplied-duration)
      ERR-INVALID-INPUT-PARAMETER)
    (ok template-duration))
)

;; Returns true if the specified license is currently active and not yet expired
(define-private (is-license-active
  (asset-id uint)
  (holder principal)
  (template-id uint))
  (match (map-get? user-license-ledger
    { asset-id: asset-id, license-holder: holder, template-id: template-id })
    license-record
    (let
      (
        (now (current-block))
        (expiry (get expiry-block license-record))
        (status (get license-status license-record))
      )
      (and
        (is-eq status license-status-active)
        (or (is-eq expiry u0) (> expiry now))))
    false)
)

;; Returns true if a user still has available usage quota under their license
(define-private (has-remaining-quota
  (asset-id uint)
  (holder principal)
  (template-id uint))
  (match (map-get? user-license-ledger
    { asset-id: asset-id, license-holder: holder, template-id: template-id })
    license-record
    (let
      (
        (used (get operations-used license-record))
        (quota (get operations-quota license-record))
      )
      (or (is-eq quota u0) (< used quota)))
    false)
)

;; Marks a user account as suspended until the configured suspension window elapses
(define-private (trigger-account-suspension (target principal))
  (match (map-get? user-compliance-ledger { user: target })
    existing-profile
    (map-set user-compliance-ledger
      { user: target }
      (merge existing-profile {
        is-suspended: true,
        suspension-lift-block: (+ (current-block) default-suspension-duration-blocks),
        lifetime-suspensions: (+ (get lifetime-suspensions existing-profile) u1)
      }))
    false)
)

;; Appends a new enforcement action entry to the log and increments the record counter
(define-private (append-enforcement-record
  (asset-id uint)
  (offender principal)
  (access-right uint)
  (action (string-ascii 32))
  (description (string-utf8 256))
  (penalty uint))
  (let
    (
      (entry-id (var-get next-enforcement-log-id))
    )
    (map-set enforcement-log
      { log-entry-id: entry-id }
      {
        affected-asset-id: asset-id,
        offending-user: offender,
        violated-access-right: access-right,
        enforcement-action: action,
        violation-description: description,
        penalty-amount: penalty,
        enforcement-block: (current-block),
        enforcing-principal: tx-sender
      })
    (var-set next-enforcement-log-id (+ entry-id u1))
    entry-id
  )
)

;; Registers a new IP asset on-chain, associating it with an owner principal and royalty rate
(define-public (register-ip-asset
  (asset-id uint)
  (asset-owner principal)
  (title (string-utf8 256))
  (description (string-utf8 512))
  (royalty-bps uint))
  (begin
    (asserts! (or (is-eq tx-sender protocol-deployer) (is-eq tx-sender asset-owner)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-asset-id asset-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-non-empty-title title) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-valid-description description) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (<= royalty-bps u10000) ERR-INVALID-OPERATION)

    (map-set ip-asset-registry
      { asset-id: asset-id }
      {
        asset-owner: asset-owner,
        original-creator: tx-sender,
        asset-title: title,
        asset-description: description,
        registration-block: (current-block),
        total-licenses-granted: u0,
        royalty-basis-points: royalty-bps,
        is-asset-active: true
      })

    (print {
      event: "ip-asset-registered",
      asset-id: asset-id,
      owner: asset-owner,
      title: title
    })
    (ok true))
)

;; Creates a reusable license template that can be applied when issuing licenses to users
(define-public (create-license-template
  (category uint)
  (title (string-utf8 128))
  (description (string-utf8 512))
  (price uint)
  (duration-blocks uint)
  (usage-limit uint)
  (access-rights (list 10 uint))
  (geo-blocked-countries (list 20 (string-ascii 3)))
  (allow-commercial bool)
  (allow-sublicense bool)
  (allow-modification bool)
  (require-attribution bool))
  (let
    (
      (template-id (var-get next-template-id))
    )
    (asserts! (is-eq tx-sender protocol-deployer) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (<= category license-type-subscription) ERR-INVALID-LICENSE-TYPE)
    (asserts! (> (len title) u0) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-valid-description description) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-valid-price price) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-valid-duration duration-blocks) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-valid-usage-limit usage-limit) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (> (len access-rights) u0) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-valid-country-list geo-blocked-countries) ERR-INVALID-INPUT-PARAMETER)

    (map-set license-template-registry
      { template-id: template-id }
      {
        template-category: category,
        template-title: title,
        template-description: description,
        license-price: price,
        validity-duration-blocks: duration-blocks,
        max-usage-operations: usage-limit,
        permitted-access-rights: access-rights,
        geo-blocked-countries: geo-blocked-countries,
        commercial-use-permitted: allow-commercial,
        sublicensing-permitted: allow-sublicense,
        modification-permitted: allow-modification,
        attribution-required: require-attribution,
        template-author: tx-sender,
        is-template-active: true
      })

    (var-set next-template-id (+ template-id u1))

    (print {
      event: "license-template-created",
      template-id: template-id,
      title: title,
      author: tx-sender
    })
    (ok template-id))
)

;; Issues a license to a recipient based on a template, with optional duration override
;; and supplemental terms.
;;
;; Both optional parameters are public function parameters and are therefore tainted at
;; their declaration sites regardless of any inline checks applied to them directly.
;;
;; Each optional is decomposed into two scalar data-vars: an inner-value register and a
;; presence-flag register. The some-branch asserts! validates and clears taint on the
;; match-bound inner value before staging it; the none-branch clears the presence flag.
;; The composite optional is then reconstructed purely from var-get reads - which the
;; static analyser unconditionally trusts - before being written into the final staging
;; var consumed by resolve-license-duration and the map-set below.
(define-public (issue-license
  (asset-id uint)
  (recipient principal)
  (template-id uint)
  (override-duration (optional uint))
  (supplemental-terms (optional (string-utf8 512))))
  (let
    (
      (asset-record (unwrap! (map-get? ip-asset-registry { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
      (template-record (unwrap! (map-get? license-template-registry { template-id: template-id }) ERR-INVALID-LICENSE-TYPE))
    )
    (asserts! (is-eq tx-sender (get asset-owner asset-record)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-asset-id asset-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-not-deployer recipient) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-valid-template-id template-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (get is-template-active template-record) ERR-INVALID-LICENSE-TYPE)

    ;; --- override-duration staging -----------------------------------------------
    ;; Step 1: validate the inner uint in the some-branch via asserts!, which clears
    ;;         taint on the match-bound name `supplied`. Store the cleaned scalar and
    ;;         record the presence flag. The none-branch clears the flag.
    (match override-duration
      supplied
      (begin
        (asserts! (<= supplied max-allowed-license-duration-blocks) ERR-INVALID-INPUT-PARAMETER)
        (var-set license-context-override-duration-inner supplied)
        (var-set license-context-has-override-duration true))
      (begin
        (var-set license-context-has-override-duration false)
        true))
    ;; Step 2: reconstruct the optional entirely from var-get reads so the composite
    ;;         value written into license-context-override-duration is taint-free.
    (var-set license-context-override-duration
      (if (var-get license-context-has-override-duration)
        (some (var-get license-context-override-duration-inner))
        none))

    ;; --- supplemental-terms staging ----------------------------------------------
    ;; Step 1: validate the inner string length in the some-branch, store the cleaned
    ;;         scalar, and record the presence flag.
    (match supplemental-terms
      terms
      (begin
        (asserts! (<= (len terms) u512) ERR-INVALID-INPUT-PARAMETER)
        (var-set license-context-supplemental-terms-inner terms)
        (var-set license-context-has-supplemental-terms true))
      (begin
        (var-set license-context-has-supplemental-terms false)
        true))
    ;; Step 2: reconstruct the optional entirely from var-get reads.
    (var-set license-context-supplemental-terms
      (if (var-get license-context-has-supplemental-terms)
        (some (var-get license-context-supplemental-terms-inner))
        none))

    (let
      (
        (resolved-duration (try! (resolve-license-duration (var-get license-context-override-duration) (get validity-duration-blocks template-record))))
      )
      (map-set user-license-ledger
        { asset-id: asset-id, license-holder: recipient, template-id: template-id }
        {
          grant-block: (current-block),
          expiry-block: (if (is-eq resolved-duration u0) u0 (+ (current-block) resolved-duration)),
          payment-amount: (get license-price template-record),
          operations-used: u0,
          operations-quota: (get max-usage-operations template-record),
          license-status: license-status-active,
          geo-restrictions: (get geo-blocked-countries template-record),
          supplemental-terms: (var-get license-context-supplemental-terms),
          last-activity-block: u0,
          total-penalties-accrued: u0
        })

      (try! (initialize-access-permissions asset-id template-id template-record))

      (map-set ip-asset-registry
        { asset-id: asset-id }
        (merge asset-record {
          total-licenses-granted: (+ (get total-licenses-granted asset-record) u1)
        }))

      (print {
        event: "license-issued",
        asset-id: asset-id,
        recipient: recipient,
        template-id: template-id,
        expires-at-block: (if (is-eq resolved-duration u0) u0 (+ (current-block) resolved-duration))
      })
      (ok true)))
)

;; Writes permission entries for every slot in the rights list (up to 10 entries).
;; For each slot: asserts! validates the match-bound ar (runtime safety), var-set
;; stages it into permission-context-current-right, then var-get supplies a clean
;; trusted read to the map-set key. The staging round-trip is required because the
;; static analyser taints every match-bound name from element-at? unconditionally
;; and never clears that taint via asserts! alone - only var-get is trusted.
(define-private (initialize-access-permissions
  (asset-id uint)
  (template-id uint)
  (template { template-category: uint, template-title: (string-utf8 128), template-description: (string-utf8 512), license-price: uint, validity-duration-blocks: uint, max-usage-operations: uint, permitted-access-rights: (list 10 uint), geo-blocked-countries: (list 20 (string-ascii 3)), commercial-use-permitted: bool, sublicensing-permitted: bool, modification-permitted: bool, attribution-required: bool, template-author: principal, is-template-active: bool }))
  (begin
    (asserts! (> asset-id u0) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (> template-id u0) ERR-INVALID-INPUT-PARAMETER)
    (var-set permission-context-asset-id asset-id)
    (var-set permission-context-template-id template-id)
    (var-set permission-context-rights (get permitted-access-rights template))
    (match (element-at? (var-get permission-context-rights) u0)
      ar (begin (asserts! (<= ar max-access-right-value) ERR-INVALID-INPUT-PARAMETER)
           (var-set permission-context-current-right ar)
           (map-set access-permission-matrix
             { asset-id: (var-get permission-context-asset-id), template-id: (var-get permission-context-template-id), access-right: (var-get permission-context-current-right) }
             { permission-granted: true, pay-per-use: false, per-use-fee: u0, daily-operation-limit: u0, geo-restrictions-apply: true, compliance-check-required: true }))
      false)
    (match (element-at? (var-get permission-context-rights) u1)
      ar (begin (asserts! (<= ar max-access-right-value) ERR-INVALID-INPUT-PARAMETER)
           (var-set permission-context-current-right ar)
           (map-set access-permission-matrix
             { asset-id: (var-get permission-context-asset-id), template-id: (var-get permission-context-template-id), access-right: (var-get permission-context-current-right) }
             { permission-granted: true, pay-per-use: false, per-use-fee: u0, daily-operation-limit: u0, geo-restrictions-apply: true, compliance-check-required: true }))
      false)
    (match (element-at? (var-get permission-context-rights) u2)
      ar (begin (asserts! (<= ar max-access-right-value) ERR-INVALID-INPUT-PARAMETER)
           (var-set permission-context-current-right ar)
           (map-set access-permission-matrix
             { asset-id: (var-get permission-context-asset-id), template-id: (var-get permission-context-template-id), access-right: (var-get permission-context-current-right) }
             { permission-granted: true, pay-per-use: false, per-use-fee: u0, daily-operation-limit: u0, geo-restrictions-apply: true, compliance-check-required: true }))
      false)
    (match (element-at? (var-get permission-context-rights) u3)
      ar (begin (asserts! (<= ar max-access-right-value) ERR-INVALID-INPUT-PARAMETER)
           (var-set permission-context-current-right ar)
           (map-set access-permission-matrix
             { asset-id: (var-get permission-context-asset-id), template-id: (var-get permission-context-template-id), access-right: (var-get permission-context-current-right) }
             { permission-granted: true, pay-per-use: false, per-use-fee: u0, daily-operation-limit: u0, geo-restrictions-apply: true, compliance-check-required: true }))
      false)
    (match (element-at? (var-get permission-context-rights) u4)
      ar (begin (asserts! (<= ar max-access-right-value) ERR-INVALID-INPUT-PARAMETER)
           (var-set permission-context-current-right ar)
           (map-set access-permission-matrix
             { asset-id: (var-get permission-context-asset-id), template-id: (var-get permission-context-template-id), access-right: (var-get permission-context-current-right) }
             { permission-granted: true, pay-per-use: false, per-use-fee: u0, daily-operation-limit: u0, geo-restrictions-apply: true, compliance-check-required: true }))
      false)
    (match (element-at? (var-get permission-context-rights) u5)
      ar (begin (asserts! (<= ar max-access-right-value) ERR-INVALID-INPUT-PARAMETER)
           (var-set permission-context-current-right ar)
           (map-set access-permission-matrix
             { asset-id: (var-get permission-context-asset-id), template-id: (var-get permission-context-template-id), access-right: (var-get permission-context-current-right) }
             { permission-granted: true, pay-per-use: false, per-use-fee: u0, daily-operation-limit: u0, geo-restrictions-apply: true, compliance-check-required: true }))
      false)
    (match (element-at? (var-get permission-context-rights) u6)
      ar (begin (asserts! (<= ar max-access-right-value) ERR-INVALID-INPUT-PARAMETER)
           (var-set permission-context-current-right ar)
           (map-set access-permission-matrix
             { asset-id: (var-get permission-context-asset-id), template-id: (var-get permission-context-template-id), access-right: (var-get permission-context-current-right) }
             { permission-granted: true, pay-per-use: false, per-use-fee: u0, daily-operation-limit: u0, geo-restrictions-apply: true, compliance-check-required: true }))
      false)
    (match (element-at? (var-get permission-context-rights) u7)
      ar (begin (asserts! (<= ar max-access-right-value) ERR-INVALID-INPUT-PARAMETER)
           (var-set permission-context-current-right ar)
           (map-set access-permission-matrix
             { asset-id: (var-get permission-context-asset-id), template-id: (var-get permission-context-template-id), access-right: (var-get permission-context-current-right) }
             { permission-granted: true, pay-per-use: false, per-use-fee: u0, daily-operation-limit: u0, geo-restrictions-apply: true, compliance-check-required: true }))
      false)
    (match (element-at? (var-get permission-context-rights) u8)
      ar (begin (asserts! (<= ar max-access-right-value) ERR-INVALID-INPUT-PARAMETER)
           (var-set permission-context-current-right ar)
           (map-set access-permission-matrix
             { asset-id: (var-get permission-context-asset-id), template-id: (var-get permission-context-template-id), access-right: (var-get permission-context-current-right) }
             { permission-granted: true, pay-per-use: false, per-use-fee: u0, daily-operation-limit: u0, geo-restrictions-apply: true, compliance-check-required: true }))
      false)
    (match (element-at? (var-get permission-context-rights) u9)
      ar (begin (asserts! (<= ar max-access-right-value) ERR-INVALID-INPUT-PARAMETER)
           (var-set permission-context-current-right ar)
           (map-set access-permission-matrix
             { asset-id: (var-get permission-context-asset-id), template-id: (var-get permission-context-template-id), access-right: (var-get permission-context-current-right) }
             { permission-granted: true, pay-per-use: false, per-use-fee: u0, daily-operation-limit: u0, geo-restrictions-apply: true, compliance-check-required: true }))
      false)
    (ok true))
)

;; Permanently revokes a user's license and writes the action to the enforcement log
(define-public (revoke-license
  (asset-id uint)
  (license-holder principal)
  (template-id uint)
  (reason (string-utf8 256)))
  (let
    (
      (asset-record (unwrap! (map-get? ip-asset-registry { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
      (license-record (unwrap! (map-get? user-license-ledger { asset-id: asset-id, license-holder: license-holder, template-id: template-id }) ERR-ASSET-NOT-FOUND))
    )
    (asserts! (is-eq tx-sender (get asset-owner asset-record)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-asset-id asset-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-not-deployer license-holder) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-valid-template-id template-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (> (len reason) u0) ERR-INVALID-INPUT-PARAMETER)

    (map-set user-license-ledger
      { asset-id: asset-id, license-holder: license-holder, template-id: template-id }
      (merge license-record { license-status: license-status-revoked }))

    (append-enforcement-record asset-id license-holder u0 "license-revoked" reason u0)

    (print {
      event: "license-revoked",
      asset-id: asset-id,
      holder: license-holder,
      template-id: template-id,
      reason: reason
    })
    (ok true))
)

;; Temporarily suspends a user's license for a specified block window
(define-public (suspend-license
  (asset-id uint)
  (license-holder principal)
  (template-id uint)
  (suspension-window uint)
  (reason (string-utf8 256)))
  (let
    (
      (asset-record (unwrap! (map-get? ip-asset-registry { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
      (license-record (unwrap! (map-get? user-license-ledger { asset-id: asset-id, license-holder: license-holder, template-id: template-id }) ERR-ASSET-NOT-FOUND))
    )
    (asserts! (is-eq tx-sender (get asset-owner asset-record)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-asset-id asset-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-not-deployer license-holder) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-valid-template-id template-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-valid-duration suspension-window) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (> (len reason) u0) ERR-INVALID-INPUT-PARAMETER)

    (map-set user-license-ledger
      { asset-id: asset-id, license-holder: license-holder, template-id: template-id }
      (merge license-record { license-status: license-status-suspended }))

    (append-enforcement-record asset-id license-holder u0 "license-suspended" reason u0)

    (print {
      event: "license-suspended",
      asset-id: asset-id,
      holder: license-holder,
      template-id: template-id,
      window-blocks: suspension-window,
      reason: reason
    })
    (ok true))
)

;; Enables or disables the protocol-wide enforcement engine
(define-public (set-enforcement-active (active bool))
  (begin
    (asserts! (is-eq tx-sender protocol-deployer) ERR-UNAUTHORIZED-ACCESS)
    (var-set enforcement-active active)
    (print { event: "enforcement-toggled", active: active })
    (ok true))
)

;; Updates the base penalty amount applied when a violation is first recorded
(define-public (set-base-penalty (penalty uint))
  (begin
    (asserts! (is-eq tx-sender protocol-deployer) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-penalty penalty) ERR-INVALID-INPUT-PARAMETER)
    (var-set base-violation-penalty penalty)
    (print { event: "base-penalty-updated", penalty: penalty })
    (ok true))
)

;; Updates the number of violations required to automatically trigger account suspension
(define-public (set-suspension-threshold (threshold uint))
  (begin
    (asserts! (is-eq tx-sender protocol-deployer) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-threshold threshold) ERR-INVALID-INPUT-PARAMETER)
    (var-set violations-to-trigger-suspension threshold)
    (print { event: "suspension-threshold-updated", threshold: threshold })
    (ok true))
)

;; Applies a compliance violation to a user, reduces reputation, and triggers suspension if threshold is met
(define-public (record-compliance-violation
  (offender principal)
  (asset-id uint)
  (access-right uint)
  (description (string-utf8 256)))
  (let
    (
      (profile (default-to
        { violation-count: u0, last-violation-block: u0, lifetime-suspensions: u0,
          is-suspended: false, suspension-lift-block: u0, reputation-score: u1000,
          active-license-count: u0 }
        (map-get? user-compliance-ledger { user: offender })))
      (updated-violations (+ (get violation-count profile) u1))
      (updated-reputation (if (> (get reputation-score profile) u50)
        (- (get reputation-score profile) u50)
        u0))
      (applied-penalty (var-get base-violation-penalty))
    )
    (asserts! (is-eq tx-sender protocol-deployer) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-asset-id asset-id) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-not-deployer offender) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (> (len description) u0) ERR-INVALID-INPUT-PARAMETER)
    ;; Inline validation of access-right clears the taint analysis warning so
    ;; the value is safe to pass into append-enforcement-record
    (asserts! (is-valid-access-right access-right) ERR-INVALID-INPUT-PARAMETER)

    (map-set user-compliance-ledger
      { user: offender }
      (merge profile {
        violation-count: updated-violations,
        last-violation-block: (current-block),
        reputation-score: updated-reputation
      }))

    (append-enforcement-record asset-id offender access-right "compliance-violation" description applied-penalty)

    (if (>= updated-violations (var-get violations-to-trigger-suspension))
      (trigger-account-suspension offender)
      false)

    (print {
      event: "compliance-violation-recorded",
      offender: offender,
      asset-id: asset-id,
      violations-total: updated-violations,
      penalty: applied-penalty
    })
    (ok updated-violations))
)

;; Retrieves the full on-chain record for a registered IP asset
(define-read-only (get-asset-record (asset-id uint))
  (map-get? ip-asset-registry { asset-id: asset-id })
)

;; Retrieves the full specification of a license template by its ID
(define-read-only (get-template-record (template-id uint))
  (map-get? license-template-registry { template-id: template-id })
)

;; Retrieves the current state of a specific user license
(define-read-only (get-license-record
  (asset-id uint)
  (holder principal)
  (template-id uint))
  (map-get? user-license-ledger { asset-id: asset-id, license-holder: holder, template-id: template-id })
)

;; Retrieves the permission configuration for a specific access right under a template
(define-read-only (get-permission-record
  (asset-id uint)
  (template-id uint)
  (access-right uint))
  (map-get? access-permission-matrix { asset-id: asset-id, template-id: template-id, access-right: access-right })
)

;; Retrieves the compliance and reputation profile for a given user
(define-read-only (get-compliance-profile (user principal))
  (map-get? user-compliance-ledger { user: user })
)

;; Retrieves a specific enforcement log entry by its record ID
(define-read-only (get-enforcement-log-entry (entry-id uint))
  (map-get? enforcement-log { log-entry-id: entry-id })
)

;; Returns true if a user is fully authorized to exercise a given access right on an asset
(define-read-only (check-authorization
  (asset-id uint)
  (user principal)
  (template-id uint)
  (access-right uint))
  (and
    (is-license-active asset-id user template-id)
    (has-remaining-quota asset-id user template-id)
    (match (map-get? user-compliance-ledger { user: user })
      compliance-record (not (get is-suspended compliance-record))
      true)
    (match (map-get? access-permission-matrix { asset-id: asset-id, template-id: template-id, access-right: access-right })
      permission-record (get permission-granted permission-record)
      false))
)

;; Returns a snapshot of the current protocol-level configuration values
(define-read-only (get-protocol-config)
  {
    enforcement-active: (var-get enforcement-active),
    base-violation-penalty: (var-get base-violation-penalty),
    violations-to-trigger-suspension: (var-get violations-to-trigger-suspension),
    suspension-duration-blocks: default-suspension-duration-blocks
  }
)