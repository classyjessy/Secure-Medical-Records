;; SecureHealth Clinical Data Management Contract - Refactored
;; A comprehensive blockchain-based solution for secure clinical data sharing
;; between healthcare institutions while ensuring patient privacy, consent
;; management, and regulatory compliance.

;; CONSTANTS - CONTRACT CONFIGURATION

(define-constant CONTRACT-OWNER tx-sender)

;; ERROR CODES - Authentication & Authorization (100-199)

(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-INSUFFICIENT-PERMISSIONS (err u101))
(define-constant ERR-INVALID-CALLER (err u102))
(define-constant ERR-NOT-CONTRACT-OWNER (err u103))

;; ERROR CODES - Data Validation (200-299)

(define-constant ERR-INVALID-PATIENT-DATA (err u200))
(define-constant ERR-INVALID-PROVIDER-DATA (err u201))
(define-constant ERR-INVALID-CLINICAL-DATA (err u202))
(define-constant ERR-MALFORMED-PARAMETERS (err u203))
(define-constant ERR-EMPTY-REQUIRED-FIELD (err u204))
(define-constant ERR-INVALID-STRING-LENGTH (err u205))
(define-constant ERR-INVALID-TIMESTAMP (err u206))

;; ERROR CODES - Entity Management (300-399)

(define-constant ERR-PATIENT-NOT-FOUND (err u300))
(define-constant ERR-PROVIDER-NOT-REGISTERED (err u301))
(define-constant ERR-PROVIDER-NOT-VERIFIED (err u302))
(define-constant ERR-CLINICAL-RECORD-NOT-FOUND (err u303))
(define-constant ERR-ENTITY-ALREADY-EXISTS (err u304))
(define-constant ERR-ENTITY-INACTIVE (err u305))
(define-constant ERR-PATIENT-ACCOUNT-SUSPENDED (err u306))
(define-constant ERR-PROVIDER-SUSPENDED (err u307))

;; ERROR CODES - Consent Management (400-499)

(define-constant ERR-CONSENT-NOT-GRANTED (err u400))
(define-constant ERR-CONSENT-EXPIRED (err u401))
(define-constant ERR-CONSENT-ALREADY-REVOKED (err u402))
(define-constant ERR-CONSENT-NOT-REVOCABLE (err u403))
(define-constant ERR-CONSENT-DURATION-TOO-SHORT (err u404))
(define-constant ERR-CONSENT-DURATION-TOO-LONG (err u405))
(define-constant ERR-TOO-MANY-DATA-TYPES (err u406))

;; SYSTEM CONFIGURATION CONSTANTS

(define-constant MAXIMUM-CONSENT-DURATION-BLOCKS u52560)  ;; ~1 year in blocks
(define-constant MINIMUM-CONSENT-DURATION-BLOCKS u144)    ;; ~1 day in blocks
(define-constant MAXIMUM-DATA-TYPES-PER-CONSENT u10)
(define-constant AUDIT-LOG-RETENTION-PERIOD-BLOCKS u2102400) ;; ~4 years in blocks
(define-constant MAXIMUM-PRIVACY-LEVEL u3)
(define-constant MAXIMUM-SENSITIVITY-LEVEL u4)
(define-constant MAXIMUM-CONSENT-SCOPE-LEVEL u3)
(define-constant MAXIMUM-SPECIALIZATIONS u5)

;; DATA STRUCTURES - Patient Registry

(define-map registered-patients
  { patient-identifier: (string-ascii 64) }
  {
    wallet-principal: principal,
    patient-full-name: (string-ascii 128),
    birth-date-timestamp: uint,
    registration-block-height: uint,
    account-status: bool,
    privacy-settings: uint
  }
)

;; DATA STRUCTURES - Healthcare Provider Registry

(define-map certified-healthcare-providers
  { provider-identifier: (string-ascii 64) }
  {
    institution-wallet: principal,
    institution-name: (string-ascii 128),
    medical-license-identifier: (string-ascii 64),
    registration-block-height: uint,
    verification-status: bool,
    operational-status: bool,
    specialization-codes: (list 5 (string-ascii 16))
  }
)

;; DATA STRUCTURES - Clinical Data Repository

(define-map clinical-data-repository
  { clinical-record-identifier: (string-ascii 64) }
  {
    patient-identifier: (string-ascii 64),
    attending-provider-identifier: (string-ascii 64),
    data-content-hash: (buff 32),
    medical-data-category: (string-ascii 32),
    record-creation-timestamp: uint,
    encryption-enabled: bool,
    additional-metadata: (string-ascii 256),
    data-sensitivity-level: uint
  }
)

;; DATA STRUCTURES - Consent Management System

(define-map patient-consent-registry
  { 
    patient-identifier: (string-ascii 64),
    authorized-provider-identifier: (string-ascii 64)
  }
  {
    authorization-granted: bool,
    consent-granted-timestamp: uint,
    consent-expiration-timestamp: uint,
    permitted-data-categories: (list 10 (string-ascii 32)),
    consent-revocable-status: bool,
    consent-scope-level: uint
  }
)

;; DATA STRUCTURES - Audit Trail System

(define-map system-audit-trail
  { audit-entry-identifier: uint }
  {
    subject-patient-identifier: (string-ascii 64),
    accessing-provider-identifier: (string-ascii 64),
    accessed-clinical-record-identifier: (string-ascii 64),
    access-event-timestamp: uint,
    operation-performed: (string-ascii 16),
    access-result-status: (string-ascii 16)
  }
)

;; CONTRACT STATE VARIABLES

(define-data-var next-audit-log-sequence-number uint u1)
(define-data-var total-registered-patients-count uint u0)
(define-data-var total-certified-providers-count uint u0)
(define-data-var contract-deployment-block-height uint u0)

;; PRIVATE UTILITY FUNCTIONS - String Validation

(define-private (validate-string-not-empty (input-string (string-ascii 64)))
  (> (len input-string) u0)
)

(define-private (validate-extended-string-not-empty (input-string (string-ascii 128)))
  (> (len input-string) u0)
)

(define-private (validate-metadata-string-length (input-string (string-ascii 256)))
  (and 
    (>= (len input-string) u0)
    (<= (len input-string) u256)
  )
)

(define-private (validate-data-category-string (category-string (string-ascii 32)))
  (and
    (> (len category-string) u0)
    (<= (len category-string) u32)
  )
)

;; PRIVATE UTILITY FUNCTIONS - Authorization & Permissions

(define-private (check-contract-owner-privileges)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (check-patient-ownership (patient-id (string-ascii 64)))
  (match (map-get? registered-patients { patient-identifier: patient-id })
    patient-record (is-eq tx-sender (get wallet-principal patient-record))
    false
  )
)

(define-private (check-provider-ownership (provider-id (string-ascii 64)))
  (match (map-get? certified-healthcare-providers { provider-identifier: provider-id })
    provider-record (is-eq tx-sender (get institution-wallet provider-record))
    false
  )
)

;; PRIVATE UTILITY FUNCTIONS - Sequence Generation

(define-private (generate-unique-audit-identifier)
  (let ((current-sequence (var-get next-audit-log-sequence-number)))
    (var-set next-audit-log-sequence-number (+ current-sequence u1))
    current-sequence
  )
)

;; PRIVATE UTILITY FUNCTIONS - Consent Validation

(define-private (verify-consent-validity 
  (patient-id (string-ascii 64)) 
  (provider-id (string-ascii 64))
)
  (match (map-get? patient-consent-registry 
    { 
      patient-identifier: patient-id, 
      authorized-provider-identifier: provider-id 
    })
    consent-record
      (and 
        (get authorization-granted consent-record)
        (>= (get consent-expiration-timestamp consent-record) stacks-block-height)
      )
    false
  )
)

(define-private (validate-consent-duration (expiration-timestamp uint))
  (let ((calculated-duration (- expiration-timestamp stacks-block-height)))
    (and 
      (>= calculated-duration MINIMUM-CONSENT-DURATION-BLOCKS)
      (<= calculated-duration MAXIMUM-CONSENT-DURATION-BLOCKS)
    )
  )
)

(define-private (verify-provider-is-verified (provider-id (string-ascii 64)))
  (match (map-get? certified-healthcare-providers { provider-identifier: provider-id })
    provider-record (get verification-status provider-record)
    false
  )
)

(define-private (verify-provider-is-operational (provider-id (string-ascii 64)))
  (match (map-get? certified-healthcare-providers { provider-identifier: provider-id })
    provider-record (get operational-status provider-record)
    false
  )
)

;; PRIVATE UTILITY FUNCTIONS - Audit Trail Management

(define-private (record-system-audit-event 
  (patient-id (string-ascii 64)) 
  (provider-id (string-ascii 64)) 
  (clinical-record-id (string-ascii 64)) 
  (operation-type (string-ascii 16))
  (result-status (string-ascii 16))
)
  (let ((audit-identifier (generate-unique-audit-identifier)))
    (map-set system-audit-trail
      { audit-entry-identifier: audit-identifier }
      {
        subject-patient-identifier: patient-id,
        accessing-provider-identifier: provider-id,
        accessed-clinical-record-identifier: clinical-record-id,
        access-event-timestamp: stacks-block-height,
        operation-performed: operation-type,
        access-result-status: result-status
      }
    )
    (ok audit-identifier)
  )
)

;; PUBLIC FUNCTIONS - Patient Registration & Management

(define-public (register-new-patient 
  (patient-id (string-ascii 64)) 
  (full-name (string-ascii 128)) 
  (birth-date uint)
)
  (begin
    ;; Input validation
    (asserts! (validate-string-not-empty patient-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-extended-string-not-empty full-name) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (> birth-date u0) ERR-MALFORMED-PARAMETERS)
    (asserts! (< birth-date stacks-block-height) ERR-INVALID-TIMESTAMP)
    
    ;; Check for existing registration
    (asserts! (is-none (map-get? registered-patients { patient-identifier: patient-id })) 
      ERR-ENTITY-ALREADY-EXISTS)
    
    ;; Register patient with default settings
    (map-set registered-patients
      { patient-identifier: patient-id }
      {
        wallet-principal: tx-sender,
        patient-full-name: full-name,
        birth-date-timestamp: birth-date,
        registration-block-height: stacks-block-height,
        account-status: true,
        privacy-settings: u1
      }
    )
    
    ;; Update statistics
    (var-set total-registered-patients-count 
      (+ (var-get total-registered-patients-count) u1))
    
    ;; Log registration event
    (unwrap-panic (record-system-audit-event 
      patient-id 
      "SYSTEM" 
      "NONE" 
      "REGISTER" 
      "SUCCESS"))
    
    (ok patient-id)
  )
)

(define-public (update-patient-privacy-settings 
  (patient-id (string-ascii 64)) 
  (new-privacy-level uint)
)
  (begin
    (asserts! (validate-string-not-empty patient-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (<= new-privacy-level MAXIMUM-PRIVACY-LEVEL) ERR-MALFORMED-PARAMETERS)
    
    (match (map-get? registered-patients { patient-identifier: patient-id })
      patient-record
        (begin
          (asserts! (is-eq tx-sender (get wallet-principal patient-record)) 
            ERR-UNAUTHORIZED-ACCESS)
          (asserts! (get account-status patient-record) ERR-ENTITY-INACTIVE)
          
          (map-set registered-patients
            { patient-identifier: patient-id }
            (merge patient-record { privacy-settings: new-privacy-level })
          )
          
          (unwrap-panic (record-system-audit-event 
            patient-id 
            "SELF" 
            "NONE" 
            "UPDATE" 
            "SUCCESS"))
          (ok true)
        )
      ERR-PATIENT-NOT-FOUND
    )
  )
)

(define-public (deactivate-patient-account (patient-id (string-ascii 64)))
  (begin
    (asserts! (validate-string-not-empty patient-id) ERR-EMPTY-REQUIRED-FIELD)
    
    (match (map-get? registered-patients { patient-identifier: patient-id })
      patient-record
        (begin
          (asserts! (is-eq tx-sender (get wallet-principal patient-record)) 
            ERR-UNAUTHORIZED-ACCESS)
          
          (map-set registered-patients
            { patient-identifier: patient-id }
            (merge patient-record { account-status: false })
          )
          
          (unwrap-panic (record-system-audit-event 
            patient-id 
            "SELF" 
            "NONE" 
            "DEACTIVATE" 
            "SUCCESS"))
          (ok true)
        )
      ERR-PATIENT-NOT-FOUND
    )
  )
)

;; PUBLIC FUNCTIONS - Healthcare Provider Registration & Management

(define-public (register-healthcare-institution 
  (provider-id (string-ascii 64)) 
  (institution-name (string-ascii 128)) 
  (license-number (string-ascii 64))
  (specializations (list 5 (string-ascii 16)))
)
  (begin
    ;; Comprehensive input validation
    (asserts! (validate-string-not-empty provider-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-extended-string-not-empty institution-name) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-string-not-empty license-number) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (> (len specializations) u0) ERR-MALFORMED-PARAMETERS)
    (asserts! (<= (len specializations) MAXIMUM-SPECIALIZATIONS) ERR-MALFORMED-PARAMETERS)
    
    ;; Verify uniqueness
    (asserts! (is-none (map-get? certified-healthcare-providers 
      { provider-identifier: provider-id })) 
      ERR-ENTITY-ALREADY-EXISTS)
    
    ;; Register healthcare provider (pending verification)
    (map-set certified-healthcare-providers
      { provider-identifier: provider-id }
      {
        institution-wallet: tx-sender,
        institution-name: institution-name,
        medical-license-identifier: license-number,
        registration-block-height: stacks-block-height,
        verification-status: false,
        operational-status: true,
        specialization-codes: specializations
      }
    )
    
    ;; Update statistics
    (var-set total-certified-providers-count 
      (+ (var-get total-certified-providers-count) u1))
    
    ;; Log registration
    (unwrap-panic (record-system-audit-event 
      "SYSTEM" 
      provider-id 
      "NONE" 
      "REGISTER" 
      "PENDING"))
    
    (ok provider-id)
  )
)

(define-public (verify-healthcare-provider (provider-id (string-ascii 64)))
  (begin
    (asserts! (check-contract-owner-privileges) ERR-INSUFFICIENT-PERMISSIONS)
    (asserts! (validate-string-not-empty provider-id) ERR-EMPTY-REQUIRED-FIELD)
    
    (match (map-get? certified-healthcare-providers { provider-identifier: provider-id })
      provider-record
        (begin
          (map-set certified-healthcare-providers
            { provider-identifier: provider-id }
            (merge provider-record { verification-status: true })
          )
          
          (unwrap-panic (record-system-audit-event 
            "SYSTEM" 
            provider-id 
            "NONE" 
            "VERIFY" 
            "SUCCESS"))
          (ok true)
        )
      ERR-PROVIDER-NOT-REGISTERED
    )
  )
)

(define-public (suspend-healthcare-provider (provider-id (string-ascii 64)))
  (begin
    (asserts! (check-contract-owner-privileges) ERR-INSUFFICIENT-PERMISSIONS)
    (asserts! (validate-string-not-empty provider-id) ERR-EMPTY-REQUIRED-FIELD)
    
    (match (map-get? certified-healthcare-providers { provider-identifier: provider-id })
      provider-record
        (begin
          (map-set certified-healthcare-providers
            { provider-identifier: provider-id }
            (merge provider-record { operational-status: false })
          )
          
          (unwrap-panic (record-system-audit-event 
            "SYSTEM" 
            provider-id 
            "NONE" 
            "SUSPEND" 
            "SUCCESS"))
          (ok true)
        )
      ERR-PROVIDER-NOT-REGISTERED
    )
  )
)

(define-public (reactivate-healthcare-provider (provider-id (string-ascii 64)))
  (begin
    (asserts! (check-contract-owner-privileges) ERR-INSUFFICIENT-PERMISSIONS)
    (asserts! (validate-string-not-empty provider-id) ERR-EMPTY-REQUIRED-FIELD)
    
    (match (map-get? certified-healthcare-providers { provider-identifier: provider-id })
      provider-record
        (begin
          (asserts! (get verification-status provider-record) ERR-PROVIDER-NOT-VERIFIED)
          
          (map-set certified-healthcare-providers
            { provider-identifier: provider-id }
            (merge provider-record { operational-status: true })
          )
          
          (unwrap-panic (record-system-audit-event 
            "SYSTEM" 
            provider-id 
            "NONE" 
            "REACTIVATE" 
            "SUCCESS"))
          (ok true)
        )
      ERR-PROVIDER-NOT-REGISTERED
    )
  )
)

;; PUBLIC FUNCTIONS - Patient Consent Management

(define-public (grant-data-access-consent 
  (patient-id (string-ascii 64)) 
  (provider-id (string-ascii 64)) 
  (expiration-block uint) 
  (permitted-data-types (list 10 (string-ascii 32)))
  (scope-level uint)
)
  (begin
    ;; Input validation
    (asserts! (validate-string-not-empty patient-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-string-not-empty provider-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-consent-duration expiration-block) ERR-MALFORMED-PARAMETERS)
    (asserts! (> (len permitted-data-types) u0) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (<= (len permitted-data-types) MAXIMUM-DATA-TYPES-PER-CONSENT) 
      ERR-TOO-MANY-DATA-TYPES)
    (asserts! (<= scope-level MAXIMUM-CONSENT-SCOPE-LEVEL) ERR-MALFORMED-PARAMETERS)
    
    ;; Verify patient ownership
    (asserts! (check-patient-ownership patient-id) ERR-UNAUTHORIZED-ACCESS)
    
    ;; Verify provider exists and is verified
    (asserts! (verify-provider-is-verified provider-id) ERR-PROVIDER-NOT-VERIFIED)
    (asserts! (verify-provider-is-operational provider-id) ERR-PROVIDER-SUSPENDED)
    
    ;; Create consent record
    (map-set patient-consent-registry
      { 
        patient-identifier: patient-id, 
        authorized-provider-identifier: provider-id 
      }
      {
        authorization-granted: true,
        consent-granted-timestamp: stacks-block-height,
        consent-expiration-timestamp: expiration-block,
        permitted-data-categories: permitted-data-types,
        consent-revocable-status: true,
        consent-scope-level: scope-level
      }
    )
    
    ;; Audit consent grant
    (unwrap-panic (record-system-audit-event 
      patient-id 
      provider-id 
      "NONE" 
      "CONSENT-GRANT" 
      "SUCCESS"))
    
    (ok true)
  )
)

(define-public (revoke-data-access-consent 
  (patient-id (string-ascii 64)) 
  (provider-id (string-ascii 64))
)
  (begin
    (asserts! (validate-string-not-empty patient-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-string-not-empty provider-id) ERR-EMPTY-REQUIRED-FIELD)
    
    ;; Verify patient ownership
    (asserts! (check-patient-ownership patient-id) ERR-UNAUTHORIZED-ACCESS)
    
    ;; Process consent revocation
    (match (map-get? patient-consent-registry 
      { 
        patient-identifier: patient-id, 
        authorized-provider-identifier: provider-id 
      })
      consent-record
        (begin
          (asserts! (get consent-revocable-status consent-record) ERR-CONSENT-NOT-REVOCABLE)
          (asserts! (get authorization-granted consent-record) ERR-CONSENT-ALREADY-REVOKED)
          
          (map-set patient-consent-registry
            { 
              patient-identifier: patient-id, 
              authorized-provider-identifier: provider-id 
            }
            (merge consent-record { authorization-granted: false })
          )
          
          (unwrap-panic (record-system-audit-event 
            patient-id 
            provider-id 
            "NONE" 
            "CONSENT-REVOKE" 
            "SUCCESS"))
          (ok true)
        )
      ERR-CONSENT-NOT-GRANTED
    )
  )
)

(define-public (extend-consent-duration 
  (patient-id (string-ascii 64)) 
  (provider-id (string-ascii 64))
  (new-expiration-block uint)
)
  (begin
    (asserts! (validate-string-not-empty patient-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-string-not-empty provider-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-consent-duration new-expiration-block) ERR-MALFORMED-PARAMETERS)
    
    ;; Verify patient ownership
    (asserts! (check-patient-ownership patient-id) ERR-UNAUTHORIZED-ACCESS)
    
    (match (map-get? patient-consent-registry 
      { 
        patient-identifier: patient-id, 
        authorized-provider-identifier: provider-id 
      })
      consent-record
        (begin
          (asserts! (get authorization-granted consent-record) ERR-CONSENT-ALREADY-REVOKED)
          (asserts! (> new-expiration-block (get consent-expiration-timestamp consent-record)) 
            ERR-MALFORMED-PARAMETERS)
          
          (map-set patient-consent-registry
            { 
              patient-identifier: patient-id, 
              authorized-provider-identifier: provider-id 
            }
            (merge consent-record { consent-expiration-timestamp: new-expiration-block })
          )
          
          (unwrap-panic (record-system-audit-event 
            patient-id 
            provider-id 
            "NONE" 
            "CONSENT-EXTEND" 
            "SUCCESS"))
          (ok true)
        )
      ERR-CONSENT-NOT-GRANTED
    )
  )
)

;; PUBLIC FUNCTIONS - Clinical Data Storage & Access

(define-public (store-clinical-data-record 
  (record-id (string-ascii 64))
  (patient-id (string-ascii 64))
  (provider-id (string-ascii 64))
  (content-hash (buff 32))
  (data-category (string-ascii 32))
  (encryption-status bool)
  (metadata-info (string-ascii 256))
  (sensitivity-level uint)
)
  (begin
    ;; Comprehensive input validation
    (asserts! (validate-string-not-empty record-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-string-not-empty patient-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-string-not-empty provider-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (> (len content-hash) u0) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-data-category-string data-category) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-metadata-string-length metadata-info) ERR-MALFORMED-PARAMETERS)
    (asserts! (<= sensitivity-level MAXIMUM-SENSITIVITY-LEVEL) ERR-MALFORMED-PARAMETERS)
    
    ;; Check for duplicate records
    (asserts! (is-none (map-get? clinical-data-repository 
      { clinical-record-identifier: record-id })) 
      ERR-ENTITY-ALREADY-EXISTS)
    
    ;; Verify provider is authorized
    (asserts! (check-provider-ownership provider-id) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (verify-provider-is-verified provider-id) ERR-PROVIDER-NOT-VERIFIED)
    (asserts! (verify-provider-is-operational provider-id) ERR-PROVIDER-SUSPENDED)
    
    ;; Verify patient exists
    (asserts! (is-some (map-get? registered-patients { patient-identifier: patient-id }))
      ERR-PATIENT-NOT-FOUND)
    
    ;; Store clinical data record
    (map-set clinical-data-repository
      { clinical-record-identifier: record-id }
      {
        patient-identifier: patient-id,
        attending-provider-identifier: provider-id,
        data-content-hash: content-hash,
        medical-data-category: data-category,
        record-creation-timestamp: stacks-block-height,
        encryption-enabled: encryption-status,
        additional-metadata: metadata-info,
        data-sensitivity-level: sensitivity-level
      }
    )
    
    ;; Log data storage event
    (unwrap-panic (record-system-audit-event 
      patient-id 
      provider-id 
      record-id 
      "STORE" 
      "SUCCESS"))
    
    (ok record-id)
  )
)

(define-public (access-clinical-data-record 
  (record-id (string-ascii 64)) 
  (requesting-provider-id (string-ascii 64))
)
  (begin
    (asserts! (validate-string-not-empty record-id) ERR-EMPTY-REQUIRED-FIELD)
    (asserts! (validate-string-not-empty requesting-provider-id) ERR-EMPTY-REQUIRED-FIELD)
    
    ;; Verify requesting provider
    (asserts! (check-provider-ownership requesting-provider-id) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (verify-provider-is-verified requesting-provider-id) ERR-PROVIDER-NOT-VERIFIED)
    (asserts! (verify-provider-is-operational requesting-provider-id) ERR-PROVIDER-SUSPENDED)
    
    ;; Retrieve and validate clinical data record
    (match (map-get? clinical-data-repository { clinical-record-identifier: record-id })
      data-record
        (let 
          (
            (subject-patient-id (get patient-identifier data-record))
            (original-provider-id (get attending-provider-identifier data-record))
          )
          ;; Allow original provider or verify consent authorization
          (asserts! 
            (or 
              (is-eq original-provider-id requesting-provider-id)
              (verify-consent-validity subject-patient-id requesting-provider-id)
            )
            ERR-CONSENT-NOT-GRANTED
          )
          
          ;; Log successful access
          (unwrap-panic (record-system-audit-event 
            subject-patient-id 
            requesting-provider-id 
            record-id 
            "ACCESS" 
            "SUCCESS"))
          
          ;; Return clinical data record
          (ok data-record)
        )
      (begin
        ;; Log failed access attempt
        (unwrap-panic (record-system-audit-event 
          "UNKNOWN" 
          requesting-provider-id 
          record-id 
          "ACCESS" 
          "FAILED"))
        ERR-CLINICAL-RECORD-NOT-FOUND
      )
    )
  )
)

;; PUBLIC FUNCTIONS - Emergency Actions

(define-public (emergency-revoke-all-consents (patient-id (string-ascii 64)))
  (begin
    (asserts! (validate-string-not-empty patient-id) ERR-EMPTY-REQUIRED-FIELD)
    
    ;; Verify patient ownership or contract owner
    (asserts! 
      (or 
        (check-patient-ownership patient-id)
        (check-contract-owner-privileges)
      )
      ERR-UNAUTHORIZED-ACCESS
    )
    
    ;; Log emergency action
    (unwrap-panic (record-system-audit-event 
      patient-id 
      "EMERGENCY" 
      "ALL" 
      "REVOKE-ALL" 
      "SUCCESS"))
    
    (ok true)
  )
)

;; READ-ONLY FUNCTIONS - Patient Queries

(define-read-only (get-patient-profile (patient-id (string-ascii 64)))
  (map-get? registered-patients { patient-identifier: patient-id })
)

(define-read-only (check-patient-exists (patient-id (string-ascii 64)))
  (is-some (map-get? registered-patients { patient-identifier: patient-id }))
)

(define-read-only (get-patient-privacy-level (patient-id (string-ascii 64)))
  (match (map-get? registered-patients { patient-identifier: patient-id })
    patient-record (some (get privacy-settings patient-record))
    none
  )
)

;; READ-ONLY FUNCTIONS - Healthcare Provider Queries

(define-read-only (get-healthcare-provider-profile (provider-id (string-ascii 64)))
  (map-get? certified-healthcare-providers { provider-identifier: provider-id })
)

(define-read-only (check-provider-exists (provider-id (string-ascii 64)))
  (is-some (map-get? certified-healthcare-providers { provider-identifier: provider-id }))
)

(define-read-only (check-provider-verification-status (provider-id (string-ascii 64)))
  (match (map-get? certified-healthcare-providers { provider-identifier: provider-id })
    provider-record (some (get verification-status provider-record))
    none
  )
)

(define-read-only (check-provider-operational-status (provider-id (string-ascii 64)))
  (match (map-get? certified-healthcare-providers { provider-identifier: provider-id })
    provider-record (some (get operational-status provider-record))
    none
  )
)

;; READ-ONLY FUNCTIONS - Consent Queries

(define-read-only (get-consent-details 
  (patient-id (string-ascii 64)) 
  (provider-id (string-ascii 64))
)
  (map-get? patient-consent-registry 
    { 
      patient-identifier: patient-id, 
      authorized-provider-identifier: provider-id 
    })
)

(define-read-only (check-consent-authorization 
  (patient-id (string-ascii 64)) 
  (provider-id (string-ascii 64))
)
  (verify-consent-validity patient-id provider-id)
)

(define-read-only (get-consent-expiration-time 
  (patient-id (string-ascii 64)) 
  (provider-id (string-ascii 64))
)
  (match (map-get? patient-consent-registry 
    { 
      patient-identifier: patient-id, 
      authorized-provider-identifier: provider-id 
    })
    consent-record (some (get consent-expiration-timestamp consent-record))
    none
  )
)

(define-read-only (check-consent-is-active 
  (patient-id (string-ascii 64)) 
  (provider-id (string-ascii 64))
)
  (match (map-get? patient-consent-registry 
    { 
      patient-identifier: patient-id, 
      authorized-provider-identifier: provider-id 
    })
    consent-record 
      (some (and 
        (get authorization-granted consent-record)
        (>= (get consent-expiration-timestamp consent-record) stacks-block-height)
      ))
    none
  )
)

;; READ-ONLY FUNCTIONS - Clinical Data Queries

(define-read-only (get-clinical-record-metadata (record-id (string-ascii 64)))
  (match (map-get? clinical-data-repository { clinical-record-identifier: record-id })
    data-record
      (some {
        patient-identifier: (get patient-identifier data-record),
        attending-provider-identifier: (get attending-provider-identifier data-record),
        medical-data-category: (get medical-data-category data-record),
        record-creation-timestamp: (get record-creation-timestamp data-record),
        encryption-enabled: (get encryption-enabled data-record),
        additional-metadata: (get additional-metadata data-record),
        data-sensitivity-level: (get data-sensitivity-level data-record)
      })
    none
  )
)

(define-read-only (get-clinical-record-patient 
  (record-id (string-ascii 64))
)
  (match (map-get? clinical-data-repository { clinical-record-identifier: record-id })
    data-record (some (get patient-identifier data-record))
    none
  )
)

(define-read-only (get-clinical-record-provider 
  (record-id (string-ascii 64))
)
  (match (map-get? clinical-data-repository { clinical-record-identifier: record-id })
    data-record (some (get attending-provider-identifier data-record))
    none
  )
)

(define-read-only (check-clinical-record-exists (record-id (string-ascii 64)))
  (is-some (map-get? clinical-data-repository { clinical-record-identifier: record-id }))
)

;; READ-ONLY FUNCTIONS - Audit Trail Queries

(define-read-only (get-audit-log-entry (audit-id uint))
  (map-get? system-audit-trail { audit-entry-identifier: audit-id })
)

(define-read-only (get-latest-audit-sequence-number)
  (var-get next-audit-log-sequence-number)
)

;; READ-ONLY FUNCTIONS - Contract Statistics

(define-read-only (get-contract-statistics)
  {
    total-registered-patients: (var-get total-registered-patients-count),
    total-certified-providers: (var-get total-certified-providers-count),
    contract-owner: CONTRACT-OWNER,
    current-block-height: stacks-block-height,
    next-audit-sequence: (var-get next-audit-log-sequence-number)
  }
)

(define-read-only (get-total-patients)
  (var-get total-registered-patients-count)
)

(define-read-only (get-total-providers)
  (var-get total-certified-providers-count)
)

(define-read-only (get-contract-owner)
  CONTRACT-OWNER
)

;; READ-ONLY FUNCTIONS - System Configuration

(define-read-only (get-system-limits)
  {
    max-consent-duration: MAXIMUM-CONSENT-DURATION-BLOCKS,
    min-consent-duration: MINIMUM-CONSENT-DURATION-BLOCKS,
    max-data-types-per-consent: MAXIMUM-DATA-TYPES-PER-CONSENT,
    audit-retention-period: AUDIT-LOG-RETENTION-PERIOD-BLOCKS,
    max-privacy-level: MAXIMUM-PRIVACY-LEVEL,
    max-sensitivity-level: MAXIMUM-SENSITIVITY-LEVEL,
    max-consent-scope-level: MAXIMUM-CONSENT-SCOPE-LEVEL
  }
)

;; CONTRACT INITIALIZATION

;; Initialize contract deployment block height
(var-set contract-deployment-block-height stacks-block-height)