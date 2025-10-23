;; foundry-attestation-core
;; Error code definitions for system responses
(define-constant ERR_UNAUTHORIZED_PRINCIPAL (err u400))
(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_DATA_ALREADY_EXISTS (err u402))
(define-constant ERR_INVALID_INPUT_LENGTH (err u403))
(define-constant ERR_VALUE_OUT_OF_RANGE (err u404))
(define-constant ERR_ACCESS_DENIED (err u405))
(define-constant ERR_INVALID_PRACTITIONER (err u406))
(define-constant ERR_MALFORMED_CATEGORY_LIST (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))
(define-constant ERR_OPERATION_FAILED (err u409))

;; System operational state variables
(define-data-var record-sequence-number uint u0)

;; System authorization principals
(define-constant PRIMARY_AUTHORITY contract-caller)
(define-constant EXECUTION_ENTITY tx-sender)

(define-data-var platform-operational-status bool true)
(define-data-var maintenance-flag bool false)

;; Clinical practitioner certification storage
(define-map provider-credentials-registry
  { practitioner-principal: principal }
  {
    license-verification-status: bool,
    specialization-codes: (list 5 (string-ascii 16)),
    credentialing-authority: principal,
    license-expiration-block: uint
  }
)

;; Primary medical record storage structure
(define-map clinical-records-database
  { vault-entry-identifier: uint }
  {
    patient-identity-string: (string-ascii 64),
    responsible-medical-authority: principal,
    clinical-data-volume: uint,
    blockchain-timestamp-marker: uint,
    comprehensive-clinical-observations: (string-ascii 128),
    medical-taxonomy-categories: (list 10 (string-ascii 32)),
    record-priority-level: uint,
    data-integrity-checksum: uint
  }
)

;; Permission control matrix for record access
(define-map access-control-matrix
  { vault-entry-identifier: uint, requesting-entity: principal }
  { 
    permission-granted-flag: bool,
    access-level-classification: uint,
    permission-expiration-block: uint
  }
)

;; Compliance and security audit logging
(define-map operation-audit-log
  { operation-id: uint }
  {
    affected-record-id: uint,
    operation-type: (string-ascii 32),
    executing-principal: principal,
    operation-timestamp: uint,
    operation-success-status: bool
  }
)



;; Transfer record responsibility to new authority
(define-public (reassign-record-authority (vault-entry-identifier uint) (new-medical-authority principal))
  (let
    (
      (current-vault-data (unwrap! (map-get? clinical-records-database { vault-entry-identifier: vault-entry-identifier }) ERR_RECORD_NOT_FOUND))
      (transfer-timestamp block-height)
    )
    ;; Validate record and permissions
    (asserts! (does-record-exist vault-entry-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get responsible-medical-authority current-vault-data) tx-sender) ERR_ACCESS_DENIED)
    (asserts! (var-get platform-operational-status) ERR_OPERATION_FAILED)

    ;; Execute authority transfer
    (map-set clinical-records-database
      { vault-entry-identifier: vault-entry-identifier }
      (merge current-vault-data { responsible-medical-authority: new-medical-authority })
    )

    ;; Log transfer operation
    (map-insert operation-audit-log
      { operation-id: (+ vault-entry-identifier u1000000) }
      {
        affected-record-id: vault-entry-identifier,
        operation-type: "CUSTODIANSHIP_TRANSFER",
        executing-principal: tx-sender,
        operation-timestamp: transfer-timestamp,
        operation-success-status: true
      }
    )

    (ok true)
  )
)

;; Emergency access protocol with comprehensive validation
(define-public (activate-emergency-protocol 
  (vault-entry-identifier uint) 
  (emergency-medical-authority principal)
  (emergency-justification (string-ascii 64))
  (override-duration-blocks uint))
  (let
    (
      (existing-vault-data (unwrap! (map-get? clinical-records-database { vault-entry-identifier: vault-entry-identifier }) ERR_RECORD_NOT_FOUND))
      (emergency-practitioner-data (unwrap! (map-get? provider-credentials-registry { practitioner-principal: emergency-medical-authority }) ERR_INVALID_PRACTITIONER))
      (override-timestamp block-height)
      (expiration-block (+ block-height override-duration-blocks))
      (emergency-operation-id (+ vault-entry-identifier u3000000))
      (current-responsible-authority (get responsible-medical-authority existing-vault-data))
    )
    ;; Validate system status for emergency operations
    (asserts! (var-get platform-operational-status) ERR_OPERATION_FAILED)
    (asserts! (not (var-get maintenance-flag)) ERR_UNAUTHORIZED_PRINCIPAL)

    ;; Validate record accessibility
    (asserts! (does-record-exist vault-entry-identifier) ERR_RECORD_NOT_FOUND)

    ;; Validate emergency authority credentials
    (asserts! (get license-verification-status emergency-practitioner-data) ERR_INVALID_PRACTITIONER)
    (asserts! (> (get license-expiration-block emergency-practitioner-data) block-height) ERR_INVALID_PRACTITIONER)

    ;; Validate justification requirements
    (asserts! (and (>= (len emergency-justification) u10) (<= (len emergency-justification) u64)) ERR_INVALID_INPUT_LENGTH)
    (asserts! (not (is-eq emergency-justification "")) ERR_INVALID_INPUT_LENGTH)

    ;; Validate override duration constraints
    (asserts! (and (>= override-duration-blocks u144) (<= override-duration-blocks u1440)) ERR_VALUE_OUT_OF_RANGE)

    ;; Prevent self-override scenario
    (asserts! (not (is-eq tx-sender current-responsible-authority)) ERR_ACCESS_DENIED)

    ;; Log emergency access event
    (map-insert operation-audit-log
      { operation-id: emergency-operation-id }
      {
        affected-record-id: vault-entry-identifier,
        operation-type: "EMERGENCY_OVERRIDE",
        executing-principal: tx-sender,
        operation-timestamp: override-timestamp,
        operation-success-status: true
      }
    )

    ;; Return emergency access confirmation
    (ok {
      emergency-access-granted: true,
      authorized-medical-authority: emergency-medical-authority,
      access-expiration-block: expiration-block,
      original-responsible-authority: current-responsible-authority,
      emergency-timestamp: override-timestamp,
      override-operation-id: emergency-operation-id
    })
  )
)

;; Verify priority classification is within bounds
(define-private (is-valid-priority-classification (priority-value uint))
  (and (>= priority-value u1) (<= priority-value u5))
)

;; Calculate integrity hash for data verification
(define-private (compute-integrity-hash (patient-name (string-ascii 64)) (data-size uint))
  (+ (len patient-name) data-size)
)

;; Check if category string meets validation criteria
(define-private (is-category-valid (taxonomy-item (string-ascii 32)))
  (and 
    (>= (len taxonomy-item) u1)
    (<= (len taxonomy-item) u32)
    (not (is-eq taxonomy-item ""))
  )
)

;; Accumulator for category list validation
(define-private (category-validator-fold (current-item (string-ascii 32)) (accumulator-state bool))
  (and accumulator-state (is-category-valid current-item))
)

;; Retrieve data volume metric from record
(define-private (fetch-data-volume-metric (vault-entry-identifier uint))
  (let
    (
      (vault-information (map-get? clinical-records-database { vault-entry-identifier: vault-entry-identifier }))
    )
    (match vault-information
      clinical-record (get clinical-data-volume clinical-record)
      u0
    )
  )
)

;; Confirm record exists in system
(define-private (does-record-exist (vault-entry-identifier uint))
  (begin
    (asserts! (> vault-entry-identifier u0) false)
    (is-some (map-get? clinical-records-database { vault-entry-identifier: vault-entry-identifier }))
  )
)

;; Validate authority owns record and has credentials
(define-private (confirm-authority-ownership (vault-entry-identifier uint) (medical-professional principal))
  (let
    (
      (vault-data (map-get? clinical-records-database { vault-entry-identifier: vault-entry-identifier }))
    )
    (match vault-data
      clinical-information 
        (and 
          (is-eq (get responsible-medical-authority clinical-information) medical-professional)
          (is-some (map-get? provider-credentials-registry { practitioner-principal: medical-professional }))
        )
      false
    )
  )
)

;; Check access permissions with expiration validation
(define-private (check-time-based-permissions (vault-entry-identifier uint) (requesting-entity principal))
  (let
    (
      (permission-data (map-get? access-control-matrix 
        { vault-entry-identifier: vault-entry-identifier, requesting-entity: requesting-entity }))
    )
    (match permission-data
      access-info
        (and 
          (get permission-granted-flag access-info)
          (> (get permission-expiration-block access-info) block-height)
        )
      false
    )
  )
)

;; Create new clinical record with validation
(define-public (register-new-clinical-record 
  (patient-identity (string-ascii 64))
  (clinical-observations (string-ascii 128))
  (taxonomy-categories (list 10 (string-ascii 32)))
  (priority-level uint))
  (let
    (
      (new-vault-identifier (+ (var-get record-sequence-number) u1))
      (creation-timestamp block-height)
      (calculated-data-volume (+ (len patient-identity) (len clinical-observations)))
      (practitioner-verification (map-get? provider-credentials-registry { practitioner-principal: tx-sender }))
    )
    ;; Validate system status
    (asserts! (var-get platform-operational-status) ERR_OPERATION_FAILED)
    (asserts! (not (var-get maintenance-flag)) ERR_UNAUTHORIZED_PRINCIPAL)
    (asserts! (is-some practitioner-verification) ERR_INVALID_PRACTITIONER)

    ;; Validate patient identity input
    (asserts! (and (>= (len patient-identity) u3) (<= (len patient-identity) u64)) ERR_INVALID_INPUT_LENGTH)
    (asserts! (not (is-eq patient-identity "")) ERR_INVALID_INPUT_LENGTH)

    ;; Validate clinical observations input
    (asserts! (and (>= (len clinical-observations) u5) (<= (len clinical-observations) u128)) ERR_INVALID_INPUT_LENGTH)
    (asserts! (not (is-eq clinical-observations "")) ERR_INVALID_INPUT_LENGTH)

    ;; Validate taxonomy categories
    (asserts! (> (len taxonomy-categories) u0) ERR_MALFORMED_CATEGORY_LIST)
    (asserts! (fold category-validator-fold taxonomy-categories true) ERR_MALFORMED_CATEGORY_LIST)

    ;; Validate priority level
    (asserts! (is-valid-priority-classification priority-level) ERR_VALUE_OUT_OF_RANGE)

    ;; Validate data volume limits
    (asserts! (<= calculated-data-volume u1000) ERR_VALUE_OUT_OF_RANGE)

    ;; Create audit log entry
    (map-insert operation-audit-log
      { operation-id: new-vault-identifier }
      {
        affected-record-id: new-vault-identifier,
        operation-type: "RECORD_CREATION",
        executing-principal: tx-sender,
        operation-timestamp: creation-timestamp,
        operation-success-status: true
      }
    )

    ;; Increment global counter
    (var-set record-sequence-number new-vault-identifier)

    (ok new-vault-identifier)
  )
)

