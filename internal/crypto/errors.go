package crypto

import "errors"

// Sentinel errors returned by the NEXUS cryptographic layer.
// Callers should inspect errors with errors.Is.
var (
	ErrInvalidKeySize   = errors.New("crypto: invalid key size")
	ErrInvalidNonce     = errors.New("crypto: invalid nonce")
	ErrNoChunks         = errors.New("crypto: no chunks provided")
	ErrChunkAuthFailed  = errors.New("crypto: chunk authentication failed")
	ErrInvalidPadding   = errors.New("crypto: invalid PURBS padding")
	ErrInvalidSignature = errors.New("crypto: invalid signature")
	ErrInvalidManifest  = errors.New("crypto: invalid manifest")
	ErrUnknownAlgorithm = errors.New("crypto: unknown algorithm")
	ErrInvalidPublicKey = errors.New("crypto: invalid public key")
)
