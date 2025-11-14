;; enclave-custodian-proto

(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_EXISTS (err u302))
(define-constant ERR_INVALID_INPUT (err u303))
(define-constant ERR_CAPACITY_EXCEEDED (err u304))
(define-constant ERR_UNAUTHORIZED (err u305))
(define-constant ERR_LOCATION_INVALID (err u306))
(define-constant ERR_OPERATION_STOPPED (err u307))
(define-constant ERR_NO_ACCESS (err u308))
(define-constant ERR_VERIFICATION_FAILED (err u309))
(define-constant ERR_PRINCIPAL_INVALID (err u310))
(define-constant ERR_TRACKING_EXISTS (err u311))
(define-constant ERR_TRACKING_MISSING (err u312))

(define-constant CONTRACT_OWNER tx-sender)

(define-data-var entity-counter uint u0)

(define-map entity-storage
  { entity-identifier: uint }
  {
    name-field: (string-ascii 64),
    owner-address: principal,
    capacity-value: uint,
    creation-height: uint,
    location-data: (string-ascii 32),
    extra-info: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

(define-map tracking-records
  { tracker-address: principal, entity-identifier: uint }
  {
    start-height: uint,
    last-update-height: uint
  }
)

(define-map permission-grants
  { entity-identifier: uint, viewer-address: principal }
  { 
    is-allowed: bool,
    granted-by: principal,
    granted-at-height: uint
  }
)

(define-public (create-new-entity (name (string-ascii 64)) (capacity uint) (location (string-ascii 32)) 
                                   (info (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get entity-counter) u1))
    )
    (asserts! (> (len name) u0) ERR_INVALID_INPUT)
    (asserts! (< (len name) u65) ERR_INVALID_INPUT)
    (asserts! (check-capacity-range capacity) ERR_CAPACITY_EXCEEDED)
    (asserts! (> (len location) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len location) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len info) u0) ERR_INVALID_INPUT)
    (asserts! (< (len info) u129) ERR_INVALID_INPUT)
    (asserts! (validate-tag-list tags) ERR_INVALID_INPUT)

    (map-insert entity-storage
      { entity-identifier: next-id }
      {
        name-field: name,
        owner-address: tx-sender,
        capacity-value: capacity,
        creation-height: block-height,
        location-data: location,
        extra-info: info,
        tag-collection: tags
      }
    )

    (map-insert permission-grants
      { entity-identifier: next-id, viewer-address: tx-sender }
      { 
        is-allowed: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )

    (var-set entity-counter next-id)
    (ok next-id)
  )
)

(define-public (update-entity-data (id uint) (new-name (string-ascii 64)) (new-capacity uint) 
                                    (new-location (string-ascii 32)) (new-info (string-ascii 128)) 
                                    (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (entity (unwrap! (map-get? entity-storage { entity-identifier: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entity-exists id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address entity) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len new-name) u0) ERR_INVALID_INPUT)
    (asserts! (< (len new-name) u65) ERR_INVALID_INPUT)
    (asserts! (check-capacity-range new-capacity) ERR_CAPACITY_EXCEEDED)
    (asserts! (> (len new-location) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len new-location) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len new-info) u0) ERR_INVALID_INPUT)
    (asserts! (< (len new-info) u129) ERR_INVALID_INPUT)
    (asserts! (validate-tag-list new-tags) ERR_INVALID_INPUT)

    (map-set entity-storage
      { entity-identifier: id }
      (merge entity { 
        name-field: new-name, 
        capacity-value: new-capacity, 
        location-data: new-location, 
        extra-info: new-info, 
        tag-collection: new-tags 
      })
    )
    (ok true)
  )
)

(define-public (change-entity-owner (id uint) (new-owner principal))
  (let
    (
      (entity (unwrap! (map-get? entity-storage { entity-identifier: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entity-exists id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-entity-owner id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_VERIFICATION_FAILED)
    (asserts! (valid-principal new-owner) ERR_PRINCIPAL_INVALID)

    (map-set entity-storage
      { entity-identifier: id }
      (merge entity { owner-address: new-owner })
    )

    (map-set permission-grants
      { entity-identifier: id, viewer-address: new-owner }
      {
        is-allowed: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (grant-view-access (id uint) (viewer principal))
  (let
    (
      (entity (unwrap! (map-get? entity-storage { entity-identifier: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entity-exists id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-entity-owner id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq viewer tx-sender)) ERR_VERIFICATION_FAILED)

    (map-set permission-grants
      { entity-identifier: id, viewer-address: viewer }
      { 
        is-allowed: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-view-access (id uint) (viewer principal))
  (let
    (
      (entity (unwrap! (map-get? entity-storage { entity-identifier: id }) ERR_RECORD_NOT_FOUND))
      (perm (unwrap! (map-get? permission-grants { entity-identifier: id, viewer-address: viewer }) ERR_UNAUTHORIZED))
    )
    (asserts! (entity-exists id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-entity-owner id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq viewer tx-sender)) ERR_VERIFICATION_FAILED)

    (map-delete permission-grants { entity-identifier: id, viewer-address: viewer })

    (if (tracking-active id viewer)
      (map-delete tracking-records { tracker-address: viewer, entity-identifier: id })
      true
    )
    (ok true)
  )
)

(define-public (add-tracking-entry (id uint))
  (let
    (
      (entity (unwrap! (map-get? entity-storage { entity-identifier: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entity-exists id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-view-permission id tx-sender) ERR_NO_ACCESS)
    (asserts! (not (tracking-active id tx-sender)) ERR_TRACKING_EXISTS)

    (map-insert tracking-records
      { tracker-address: tx-sender, entity-identifier: id }
      {
        start-height: block-height,
        last-update-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (run-verification-protocol (id uint) (token uint) (label (string-ascii 32)))
  (let
    (
      (entity (unwrap! (map-get? entity-storage { entity-identifier: id }) ERR_RECORD_NOT_FOUND))
      (perm (unwrap! (map-get? permission-grants { entity-identifier: id, viewer-address: tx-sender }) ERR_NO_ACCESS))
      (hash-result (+ id block-height (get capacity-value entity)))
    )
    (asserts! (entity-exists id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-view-permission id tx-sender) ERR_NO_ACCESS)
    (asserts! (> (len label) u0) ERR_INVALID_INPUT)
    (asserts! (< (len label) u33) ERR_INVALID_INPUT)
    (asserts! (> token u0) ERR_VERIFICATION_FAILED)

    (asserts! (is-eq (mod hash-result u1000) (mod token u1000)) ERR_VERIFICATION_FAILED)

    (map-set permission-grants
      { entity-identifier: id, viewer-address: tx-sender }
      (merge perm { granted-at-height: block-height })
    )

    (ok hash-result)
  )
)

(define-public (record-audit-log (id uint) (action (string-ascii 32)) (metadata (string-ascii 96)))
  (let
    (
      (entity (unwrap! (map-get? entity-storage { entity-identifier: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entity-exists id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-view-permission id tx-sender) ERR_NO_ACCESS)
    (asserts! (> (len action) u0) ERR_INVALID_INPUT)
    (asserts! (< (len action) u33) ERR_INVALID_INPUT)
    (asserts! (> (len metadata) u0) ERR_INVALID_INPUT)
    (asserts! (< (len metadata) u97) ERR_INVALID_INPUT)

    (map-set permission-grants
      { entity-identifier: id, viewer-address: tx-sender }
      { 
        is-allowed: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (check-entity-integrity (id uint))
  (let
    (
      (entity (unwrap! (map-get? entity-storage { entity-identifier: id }) ERR_RECORD_NOT_FOUND))
      (owner-perm (map-get? permission-grants { entity-identifier: id, viewer-address: (get owner-address entity) }))
    )
    (asserts! (entity-exists id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-entity-owner id tx-sender) ERR_UNAUTHORIZED)

    (asserts! (is-some owner-perm) ERR_NO_ACCESS)
    (asserts! (and (> (len (get name-field entity)) u0) (< (len (get name-field entity)) u65)) ERR_INVALID_INPUT)
    (asserts! (check-capacity-range (get capacity-value entity)) ERR_CAPACITY_EXCEEDED)
    (asserts! (and (> (len (get location-data entity)) u0) (< (len (get location-data entity)) u33)) ERR_LOCATION_INVALID)
    (asserts! (and (> (len (get extra-info entity)) u0) (< (len (get extra-info entity)) u129)) ERR_INVALID_INPUT)
    (asserts! (validate-tag-list (get tag-collection entity)) ERR_INVALID_INPUT)

    (ok true)
  )
)

(define-public (admin-transfer-ownership (id uint) (new-owner principal) (justification (string-ascii 64)))
  (let
    (
      (entity (unwrap! (map-get? entity-storage { entity-identifier: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (asserts! (entity-exists id) ERR_RECORD_NOT_FOUND)
    (asserts! (valid-principal new-owner) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len justification) u0) ERR_INVALID_INPUT)
    (asserts! (< (len justification) u65) ERR_INVALID_INPUT)
    (asserts! (not (is-eq new-owner (get owner-address entity))) ERR_VERIFICATION_FAILED)

    (map-set entity-storage
      { entity-identifier: id }
      (merge entity { owner-address: new-owner })
    )

    (map-set permission-grants
      { entity-identifier: id, viewer-address: new-owner }
      {
        is-allowed: true,
        granted-by: CONTRACT_OWNER,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)


(define-private (validate-tag-list (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-valid-tag tags)) (len tags))
  )
)

(define-private (is-valid-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (check-capacity-range (cap uint))
  (and (> cap u0) (< cap u1000000000))
)

(define-private (entity-exists (id uint))
  (is-some (map-get? entity-storage { entity-identifier: id }))
)

(define-private (is-entity-owner (id uint) (addr principal))
  (match (map-get? entity-storage { entity-identifier: id })
    entity (is-eq (get owner-address entity) addr)
    false
  )
)

(define-private (valid-principal (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

(define-private (has-view-permission (id uint) (addr principal))
  (match (map-get? permission-grants { entity-identifier: id, viewer-address: addr })
    perm (get is-allowed perm)
    false
  )
)

(define-private (tracking-active (id uint) (addr principal))
  (is-some (map-get? tracking-records { tracker-address: addr, entity-identifier: id }))
)

(define-private (get-capacity-value (id uint))
  (default-to u0 
    (get capacity-value 
      (map-get? entity-storage { entity-identifier: id })
    )
  )
)


