
(define-constant ERR-UNAUTHORIZED (err u100))
(define-constant ERR-FACILITY-EXISTS (err u101))
(define-constant ERR-FACILITY-NOT-FOUND (err u102))
(define-constant ERR-INVALID-ASSESSMENT (err u103))
(define-constant ERR-INVALID-ZONE (err u104))

(define-data-var security-consultant principal tx-sender)
(define-data-var total-facilities uint u0)
(define-data-var assessment-counter uint u0)

(define-map facilities
  { facility-id: uint }
  {
    name: (string-ascii 256),
    location: (string-ascii 256),
    facility-type: (string-ascii 64),
    risk-level: uint,
    assessment-date: uint,
    security-score: uint
  }
)

(define-map vulnerability-assessments
  { facility-id: uint, assessment-id: uint }
  {
    assessment-type: (string-ascii 128),
    severity: uint,
    status: (string-ascii 32),
    remediation-cost: uint
  }
)

(define-map access-control-zones
  { facility-id: uint, zone-id: uint }
  {
    zone-name: (string-ascii 128),
    access-level: uint,
    authorized-personnel: uint,
    status: (string-ascii 32)
  }
)

(define-map incident-logs
  { facility-id: uint, incident-id: uint }
  {
    incident-type: (string-ascii 128),
    severity-level: uint,
    response-time: uint,
    resolved: bool
  }
)

(define-read-only (is-consultant (caller principal))
  (is-eq caller (var-get security-consultant))
)

(define-public (register-facility 
  (facility-id uint)
  (name (string-ascii 256))
  (location (string-ascii 256))
  (facility-type (string-ascii 64)))
  (begin
    (asserts! (is-consultant tx-sender) ERR-UNAUTHORIZED)
    (asserts! (is-none (map-get? facilities { facility-id: facility-id })) ERR-FACILITY-EXISTS)
    (map-set facilities
      { facility-id: facility-id }
      {
        name: name,
        location: location,
        facility-type: facility-type,
        risk-level: u5,
        assessment-date: u0,
        security-score: u0
      }
    )
    (var-set total-facilities (+ (var-get total-facilities) u1))
    (ok true)
  )
)

(define-public (record-vulnerability 
  (facility-id uint)
  (assessment-id uint)
  (assessment-type (string-ascii 128))
  (severity uint)
  (remediation-cost uint))
  (begin
    (asserts! (is-consultant tx-sender) ERR-UNAUTHORIZED)
    (asserts! (is-some (map-get? facilities { facility-id: facility-id })) ERR-FACILITY-NOT-FOUND)
    (asserts! (<= severity u10) ERR-INVALID-ASSESSMENT)
    (map-set vulnerability-assessments
      { facility-id: facility-id, assessment-id: assessment-id }
      {
        assessment-type: assessment-type,
        severity: severity,
        status: "pending",
        remediation-cost: remediation-cost
      }
    )
    (ok true)
  )
)

(define-public (setup-access-control 
  (facility-id uint)
  (zone-id uint)
  (zone-name (string-ascii 128))
  (access-level uint)
  (authorized-personnel uint))
  (begin
    (asserts! (is-consultant tx-sender) ERR-UNAUTHORIZED)
    (asserts! (is-some (map-get? facilities { facility-id: facility-id })) ERR-FACILITY-NOT-FOUND)
    (asserts! (<= zone-id u20) ERR-INVALID-ZONE)
    (map-set access-control-zones
      { facility-id: facility-id, zone-id: zone-id }
      {
        zone-name: zone-name,
        access-level: access-level,
        authorized-personnel: authorized-personnel,
        status: "active"
      }
    )
    (ok true)
  )
)

(define-public (log-incident 
  (facility-id uint)
  (incident-id uint)
  (incident-type (string-ascii 128))
  (severity-level uint)
  (response-time uint))
  (begin
    (asserts! (is-consultant tx-sender) ERR-UNAUTHORIZED)
    (asserts! (is-some (map-get? facilities { facility-id: facility-id })) ERR-FACILITY-NOT-FOUND)
    (asserts! (<= severity-level u10) ERR-INVALID-ASSESSMENT)
    (map-set incident-logs
      { facility-id: facility-id, incident-id: incident-id }
      {
        incident-type: incident-type,
        severity-level: severity-level,
        response-time: response-time,
        resolved: false
      }
    )
    (ok true)
  )
)

(define-public (update-security-score 
  (facility-id uint)
  (score uint)
  (risk-level uint))
  (begin
    (asserts! (is-consultant tx-sender) ERR-UNAUTHORIZED)
    (asserts! (is-some (map-get? facilities { facility-id: facility-id })) ERR-FACILITY-NOT-FOUND)
    (asserts! (and (<= score u100) (<= risk-level u10)) ERR-INVALID-ASSESSMENT)
    (let ((facility (unwrap! (map-get? facilities { facility-id: facility-id }) ERR-FACILITY-NOT-FOUND)))
      (map-set facilities
        { facility-id: facility-id }
        (merge facility { security-score: score, risk-level: risk-level, assessment-date: u0 })
      )
      (ok true)
    )
  )
)

(define-read-only (get-facility-info (facility-id uint))
  (map-get? facilities { facility-id: facility-id })
)

(define-read-only (get-vulnerability 
  (facility-id uint)
  (assessment-id uint))
  (map-get? vulnerability-assessments { facility-id: facility-id, assessment-id: assessment-id })
)

(define-read-only (get-access-zone 
  (facility-id uint)
  (zone-id uint))
  (map-get? access-control-zones { facility-id: facility-id, zone-id: zone-id })
)

(define-read-only (get-incident 
  (facility-id uint)
  (incident-id uint))
  (map-get? incident-logs { facility-id: facility-id, incident-id: incident-id })
)

(define-public (resolve-incident 
  (facility-id uint)
  (incident-id uint))
  (begin
    (asserts! (is-consultant tx-sender) ERR-UNAUTHORIZED)
    (asserts! (is-some (map-get? incident-logs { facility-id: facility-id, incident-id: incident-id })) ERR-FACILITY-NOT-FOUND)
    (let ((incident (unwrap! (map-get? incident-logs { facility-id: facility-id, incident-id: incident-id }) ERR-FACILITY-NOT-FOUND)))
      (map-set incident-logs
        { facility-id: facility-id, incident-id: incident-id }
        (merge incident { resolved: true })
      )
      (ok true)
    )
  )
)

