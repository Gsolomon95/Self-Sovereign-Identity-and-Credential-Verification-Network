(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-already-revoked (err u104))

(define-non-fungible-token credential-nft uint)

(define-map credentials
    uint 
    {
        issuer: principal,
        holder: principal,
        credential-type: (string-ascii 64),
        issue-date: uint,
        expiry-date: uint,
        metadata: (string-ascii 256)
    }
)

(define-map issuers 
    principal 
    {
        name: (string-ascii 64),
        verified: bool,
        credentials-issued: uint
    }
)

(define-map identity-holders
    principal
    {
        did: (string-ascii 64),
        credentials-owned: uint
    }
)

(define-data-var credential-counter uint u0)

(define-map revoked-credentials
    uint
    {
        revoked-by: principal,
        revocation-date: uint,
        reason: (string-ascii 128)
    }
)

(define-public (register-issuer (name (string-ascii 64)))
    (let
        ((issuer tx-sender))
        (asserts! (is-none (map-get? issuers issuer)) err-already-exists)
        (ok (map-set issuers 
            issuer
            {
                name: name,
                verified: false,
                credentials-issued: u0
            }
        ))
    )
)

(define-public (verify-issuer (issuer principal))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (asserts! (is-some (map-get? issuers issuer)) err-not-found)
        (ok (map-set issuers 
            issuer
            (merge (unwrap-panic (map-get? issuers issuer))
                { verified: true })
        ))
    )
)

(define-public (register-identity (did (string-ascii 64)))
    (let
        ((user tx-sender))
        (asserts! (is-none (map-get? identity-holders user)) err-already-exists)
        (ok (map-set identity-holders
            user
            {
                did: did,
                credentials-owned: u0
            }
        ))
    )
)

(define-public (issue-credential 
    (holder principal)
    (credential-type (string-ascii 64))
    (expiry-date uint)
    (metadata (string-ascii 256)))
    (let
        ((issuer tx-sender)
         (credential-id (var-get credential-counter))
         (issuer-data (unwrap! (map-get? issuers issuer) err-not-found)))
        
        (asserts! (get verified issuer-data) err-unauthorized)
        (asserts! (is-some (map-get? identity-holders holder)) err-not-found)
        
        (try! (nft-mint? credential-nft credential-id holder))
        
        (map-set credentials
            credential-id
            {
                issuer: issuer,
                holder: holder,
                credential-type: credential-type,
                issue-date: burn-block-height,
                expiry-date: expiry-date,
                metadata: metadata
            }
        )
        
        (map-set issuers
            issuer
            (merge issuer-data 
                { credentials-issued: (+ (get credentials-issued issuer-data) u1) })
        )
        
        (map-set identity-holders
            holder
            (merge (unwrap-panic (map-get? identity-holders holder))
                { credentials-owned: (+ (get credentials-owned (unwrap-panic (map-get? identity-holders holder))) u1) })
        )
        
        (var-set credential-counter (+ credential-id u1))
        (ok credential-id)
    )
)

(define-public (revoke-credential (credential-id uint) (reason (string-ascii 128)))
    (let
        ((credential (unwrap! (map-get? credentials credential-id) err-not-found))
         (issuer tx-sender))

        (asserts! (is-eq issuer (get issuer credential)) err-unauthorized)
        (asserts! (is-none (map-get? revoked-credentials credential-id)) err-already-revoked)

        (ok (map-set revoked-credentials
            credential-id
            {
                revoked-by: issuer,
                revocation-date: burn-block-height,
                reason: reason
            }
        ))
    )
)

(define-public (transfer-credential (credential-id uint) (new-holder principal))
    (let
        ((credential (unwrap! (map-get? credentials credential-id) err-not-found))
         (current-holder tx-sender)
         (old-holder-data (unwrap! (map-get? identity-holders current-holder) err-not-found))
         (new-holder-data (unwrap! (map-get? identity-holders new-holder) err-not-found)))
        (asserts! (is-eq current-holder (get holder credential)) err-unauthorized)
        (asserts! (is-some (map-get? identity-holders new-holder)) err-not-found)
        (asserts! (is-none (map-get? revoked-credentials credential-id)) err-already-revoked)
        (try! (nft-transfer? credential-nft credential-id current-holder new-holder))
        (map-set credentials
            credential-id
            (merge credential { holder: new-holder })
        )
        (map-set identity-holders
            current-holder
            (merge old-holder-data { credentials-owned: (- (get credentials-owned old-holder-data) u1) })
        )
        (map-set identity-holders
            new-holder
            (merge new-holder-data { credentials-owned: (+ (get credentials-owned new-holder-data) u1) })
        )
        (ok true)
    )
)

(define-public (extend-credential-expiry (credential-id uint) (new-expiry-date uint))
    (let
        ((credential (unwrap! (map-get? credentials credential-id) err-not-found))
         (issuer tx-sender))
        (asserts! (is-eq issuer (get issuer credential)) err-unauthorized)
        (asserts! (is-none (map-get? revoked-credentials credential-id)) err-already-revoked)
        (asserts! (> new-expiry-date (get expiry-date credential)) err-unauthorized)
        (ok (map-set credentials
            credential-id
            (merge credential { expiry-date: new-expiry-date })
        ))
    )
)

(define-read-only (get-credential (credential-id uint))
    (ok (unwrap! (map-get? credentials credential-id) err-not-found))
)

(define-read-only (get-issuer-info (issuer principal))
    (ok (unwrap! (map-get? issuers issuer) err-not-found))
)

(define-read-only (get-identity-info (holder principal))
    (ok (unwrap! (map-get? identity-holders holder) err-not-found))
)

(define-read-only (verify-credential (credential-id uint))
    (let
        ((credential (unwrap! (map-get? credentials credential-id) err-not-found)))
        (ok {
            is-valid: (and
                (is-some (map-get? credentials credential-id))
                (<= burn-block-height (get expiry-date credential))
                (get verified (unwrap! (map-get? issuers (get issuer credential)) err-not-found))
                (is-none (map-get? revoked-credentials credential-id))
            ),
            issuer: (get issuer credential),
            holder: (get holder credential)
        })
    )
)

(define-read-only (get-revocation-info (credential-id uint))
    (ok (map-get? revoked-credentials credential-id))
)