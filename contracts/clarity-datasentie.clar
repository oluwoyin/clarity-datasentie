;; DataSentie - Guardian of information integrity

;; Core operational constants
(define-constant ERROR_NOT_AUTHORIZED (err u100))
(define-constant ERROR_RECORD_NOT_FOUND (err u101))
(define-constant ERROR_RECORD_EXISTS (err u102))
(define-constant ERROR_TAG_VALIDATION_FAILED (err u103))
(define-constant ERROR_INVALID_INPUT (err u104))
(define-constant ERROR_VALUE_OUT_OF_RANGE (err u105))
(define-constant ERROR_OWNER_MISMATCH (err u106))
(define-constant ERROR_ADMIN_ONLY (err u107))
(define-constant ERROR_ACCESS_DENIED (err u108))

;; Contract deployer becomes system administrator
(define-constant contract-administrator tx-sender)

;; Global counter for record tracking
(define-data-var record-counter uint u0)

;; System configuration variables
(define-data-var system-health-score uint u100)
(define-data-var operation-status-code uint u1)

;; Storage map for record access permissions
(define-map access-control-list
  { record-id: uint, permitted-user: principal }
  { has-access: bool }
)

;; Primary storage for all records
(define-map record-storage
  { record-id: uint }
  {
    record-title: (string-ascii 64),
    owner-address: principal,
    value-amount: uint,
    creation-height: uint,
    metadata-field: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

;; Relationship mapping between records
(define-map record-links
  { source-record: uint, target-record: uint }
  { link-strength: uint, link-type: (string-ascii 32) }
)

;; Retrieves value amount from record
(define-private (get-record-value (record-id uint))
  (default-to u0
    (get value-amount
      (map-get? record-storage { record-id: record-id })
    )
  )
)

;; Validates individual tag format
(define-private (is-valid-tag (tag-item (string-ascii 32)))
  (and 
    (> (len tag-item) u0)
    (< (len tag-item) u33)
  )
)

;; Validates complete tag collection
(define-private (are-tags-valid (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter is-valid-tag tag-list)) (len tag-list))
  )
)


;; Validates if record exists in storage
(define-private (does-record-exist (record-id uint))
  (is-some (map-get? record-storage { record-id: record-id }))
)

;; Verifies record ownership by principal
(define-private (is-record-owner (record-id uint) (user-principal principal))
  (match (map-get? record-storage { record-id: record-id })
    record-data (is-eq (get owner-address record-data) user-principal)
    false
  )
)

;; Checks if two values are within acceptable range
(define-private (values-within-range (value-a uint) (value-b uint))
  (let
    (
      (difference (if (> value-a value-b)
                          (- value-a value-b)
                          (- value-b value-a)))
      (max-allowed-diff u50)
    )
    (< difference max-allowed-diff)
  )
)

;; Validates title field constraints
(define-private (is-title-valid (record-title (string-ascii 64)) (record-id uint))
  (and
    (> (len record-title) u0)
    (< (len record-title) u65)
  )
)

;; Validates metadata field requirements
(define-private (is-metadata-valid (metadata-field (string-ascii 128)))
  (and
    (> (len metadata-field) u0)
    (< (len metadata-field) u129)
  )
)

;; Validates batch operations on multiple records
(define-private (validate-batch-records (record-list (list 5 uint)))
  (and
    (> (len record-list) u0)
    (<= (len record-list) u5)
    (is-eq (len (filter does-record-exist record-list)) (len record-list))
  )
)

;; Creates new record in the system
(define-public (create-new-record 
  (record-title (string-ascii 64))
  (value-amount uint)
  (metadata-field (string-ascii 128))
  (tag-collection (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get record-counter) u1))
    )
    (asserts! (is-title-valid record-title new-record-id) ERROR_INVALID_INPUT)
    (asserts! (> value-amount u0) ERROR_VALUE_OUT_OF_RANGE)
    (asserts! (< value-amount u1000000000) ERROR_VALUE_OUT_OF_RANGE)
    (asserts! (is-metadata-valid metadata-field) ERROR_INVALID_INPUT)
    (asserts! (are-tags-valid tag-collection) ERROR_TAG_VALIDATION_FAILED)

    (map-insert record-storage
      { record-id: new-record-id }
      {
        record-title: record-title,
        owner-address: tx-sender,
        value-amount: value-amount,
        creation-height: block-height,
        metadata-field: metadata-field,
        tag-collection: tag-collection
      }
    )

    (map-insert access-control-list
      { record-id: new-record-id, permitted-user: tx-sender }
      { has-access: true }
    )

    (var-set record-counter new-record-id)
    (ok new-record-id)
  )
)

;; Transfers record ownership to new principal
(define-public (transfer-record-ownership (record-id uint) (new-owner principal))
  (let
    (
      (current-record (unwrap! (map-get? record-storage { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address current-record) tx-sender) ERROR_NOT_AUTHORIZED)

    (map-set record-storage
      { record-id: record-id }
      (merge current-record { owner-address: new-owner })
    )
    (ok true)
  )
)

;; Updates record configuration parameters
(define-public (update-record-data 
  (record-id uint)
  (new-title (string-ascii 64))
  (new-value uint)
  (new-metadata (string-ascii 128))
  (new-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (current-record (unwrap! (map-get? record-storage { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address current-record) tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (is-title-valid new-title record-id) ERROR_INVALID_INPUT)
    (asserts! (> new-value u0) ERROR_VALUE_OUT_OF_RANGE)
    (asserts! (< new-value u1000000000) ERROR_VALUE_OUT_OF_RANGE)
    (asserts! (is-metadata-valid new-metadata) ERROR_INVALID_INPUT)
    (asserts! (are-tags-valid new-tags) ERROR_TAG_VALIDATION_FAILED)

    (map-set record-storage
      { record-id: record-id }
      (merge current-record { 
        record-title: new-title, 
        value-amount: new-value, 
        metadata-field: new-metadata, 
        tag-collection: new-tags 
      })
    )
    (ok true)
  )
)

;; Synchronizes multiple related records
(define-public (batch-sync-records 
  (main-record uint)
  (related-records (list 5 uint))
  (sync-metadata (string-ascii 128))
)
  (let
    (
      (main-record-data (unwrap! (map-get? record-storage { record-id: main-record }) ERROR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist main-record) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address main-record-data) tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (validate-batch-records related-records) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-metadata-valid sync-metadata) ERROR_INVALID_INPUT)

    (ok true)
  )
)

;; Creates link between two records
(define-public (link-records 
  (source-record uint)
  (target-record uint)
  (link-strength uint)
  (link-type (string-ascii 32))
)
  (begin
    (asserts! (does-record-exist source-record) ERROR_RECORD_NOT_FOUND)
    (asserts! (does-record-exist target-record) ERROR_RECORD_NOT_FOUND)
    (asserts! (> link-strength u0) ERROR_VALUE_OUT_OF_RANGE)
    (asserts! (< link-strength u100) ERROR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len link-type) u0) ERROR_INVALID_INPUT)
    (asserts! (< (len link-type) u33) ERROR_INVALID_INPUT)

    (map-insert record-links
      { source-record: source-record, target-record: target-record }
      { link-strength: link-strength, link-type: link-type }
    )
    (ok true)
  )
)

;; Evaluates system health based on record count
(define-public (check-system-health)
  (let
    (
      (total-records (var-get record-counter))
      (minimum-threshold u100)
    )
    (ok (> total-records minimum-threshold))
  )
)

;; Computes record characteristic score
(define-public (compute-record-score (record-id uint))
  (let
    (
      (current-record (unwrap! (map-get? record-storage { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (value-component (get value-amount current-record))
      (height-component (get creation-height current-record))
    )
    (ok (* value-component height-component))
  )
)

;; Administrator function to modify system parameters
(define-public (set-system-health-score (new-score uint))
  (begin
    (asserts! (is-eq tx-sender contract-administrator) ERROR_ADMIN_ONLY)
    (asserts! (> new-score u0) ERROR_VALUE_OUT_OF_RANGE)
    (asserts! (< new-score u10000) ERROR_VALUE_OUT_OF_RANGE)
    (var-set system-health-score new-score)
    (ok true)
  )
)

;; Creates authenticated backup of record
(define-public (backup-record-with-verification 
  (record-id uint) 
  (auth-key (string-ascii 64))
  (hash-verification (string-ascii 128))
)
  (let
    (
      (current-record (unwrap! (map-get? record-storage { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (backup-id (+ (var-get record-counter) u1000000))
    )
    (asserts! (does-record-exist record-id) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-record-owner record-id tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (> (len auth-key) u0) ERROR_INVALID_INPUT)
    (asserts! (< (len auth-key) u65) ERROR_INVALID_INPUT)
    (asserts! (> (len hash-verification) u0) ERROR_INVALID_INPUT)
    (asserts! (< (len hash-verification) u129) ERROR_INVALID_INPUT)

    (map-insert access-control-list
      { record-id: backup-id, permitted-user: tx-sender }
      { has-access: true }
    )

    (ok backup-id)
  )
)

;; Locks record from further modifications
(define-public (lock-record (record-id uint) (lock-reason (string-ascii 128)))
  (let
    (
      (current-record (unwrap! (map-get? record-storage { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (existing-metadata (get metadata-field current-record))
    )
    (asserts! (does-record-exist record-id) ERROR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq tx-sender contract-administrator)
      (is-eq (get owner-address current-record) tx-sender)
    ) ERROR_NOT_AUTHORIZED)
    (asserts! (> (len lock-reason) u0) ERROR_INVALID_INPUT)
    (asserts! (< (len lock-reason) u129) ERROR_INVALID_INPUT)

    (map-delete access-control-list
      { record-id: record-id, permitted-user: (get owner-address current-record) }
    )

    (ok true)
  )
)

