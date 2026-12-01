package nativemsg

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	HostName        = "dev.bei3mat6.host"
	ProtocolVersion = 1
)

var (
	ErrInvalidRequest   = errors.New("invalid request")
	ErrUnauthorized     = errors.New("pairing not confirmed or revoked")
	ErrReplay           = errors.New("replayed or out-of-order sequence number")
	ErrVaultLocked      = errors.New("vault is locked")
	ErrOriginRejected   = errors.New("origin or frame rejected")
	ErrUserGestureReq   = errors.New("explicit user gesture required to fill")
	ErrNoMatchingEntry  = errors.New("entry does not match current origin")
	ErrUnsupportedOp    = errors.New("unsupported operation")
)

type Envelope struct {
	Version int    `json:"v"`
	Op      string `json:"op"`
	PairID  string `json:"pairId,omitempty"`
	Seq     uint64 `json:"seq,omitempty"`
	// Plaintext payload for unauthenticated handshake ops (ping, pair_begin).
	ExtPub      string `json:"extPub,omitempty"`
	ExtensionID string `json:"extensionId,omitempty"`
	Browser     string `json:"browser,omitempty"`
	// Base64-encoded AES-256-GCM ciphertext for authenticated ops.
	Ciphertext string `json:"ciphertext,omitempty"`
}

type Response struct {
	OK         bool   `json:"ok"`
	ErrorCode  string `json:"errorCode,omitempty"`
	Error      string `json:"error,omitempty"`
	PairID     string `json:"pairId,omitempty"`
	HostPub    string `json:"hostPub,omitempty"`
	SASCode    string `json:"sasCode,omitempty"`
	Seq        uint64 `json:"seq,omitempty"`
	Ciphertext string `json:"ciphertext,omitempty"`
	Unlocked   bool   `json:"unlocked,omitempty"`
}

type ListMatchesRequest struct {
	PageURL  string `json:"pageUrl"`
	FrameURL string `json:"frameUrl,omitempty"`
}

type MatchSummary struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Username    string `json:"username"`
	HasTOTP     bool   `json:"hasTotp"`
	MatchReason string `json:"matchReason"`
}

type ListMatchesResponse struct {
	Matches []MatchSummary `json:"matches"`
}

type FillRequest struct {
	EntryID     string `json:"entryId"`
	PageURL     string `json:"pageUrl"`
	FrameURL    string `json:"frameUrl,omitempty"`
	UserGesture bool   `json:"userGesture"`
	IncludeTOTP bool   `json:"includeTotp,omitempty"`
}

type FillResponse struct {
	Username      string `json:"username"`
	Password      string `json:"password"`
	TOTPCode      string `json:"totpCode,omitempty"`
	TOTPRemaining uint32 `json:"totpRemaining,omitempty"`
}

type SaveCredentialRequest struct {
	PageURL  string `json:"pageUrl"`
	FrameURL string `json:"frameUrl,omitempty"`
	Title    string `json:"title,omitempty"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type SaveCredentialResponse struct {
	Queued bool   `json:"queued"`
	Notice string `json:"notice"`
}

// DeriveSessionKey computes a 32-byte AES-256-GCM session key and a 6-digit human-readable
// SAS confirmation code from an X25519 ECDH key exchange.
func DeriveSessionKey(priv *ecdh.PrivateKey, peerPubBytes []byte, pairID string, hostIsLocal bool) (key [32]byte, sasCode string, err error) {
	peerPub, err := ecdh.X25519().NewPublicKey(peerPubBytes)
	if err != nil {
		return key, "", ErrInvalidRequest
	}
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return key, "", ErrInvalidRequest
	}
	defer clear(shared)

	localPub := priv.PublicKey().Bytes()
	var hostPub, extPub []byte
	if hostIsLocal {
		hostPub, extPub = localPub, peerPubBytes
	} else {
		hostPub, extPub = peerPubBytes, localPub
	}

	// Deterministic SAS code bound to both ephemeral public keys and pairID.
	h := sha256.New()
	h.Write([]byte("B3NM-SAS-v1:"))
	h.Write([]byte(pairID))
	h.Write(hostPub)
	h.Write(extPub)
	sum := h.Sum(nil)
	codeNum := binary.BigEndian.Uint32(sum[:4]) % 1000000
	sasCode = fmt.Sprintf("%06d", codeNum)

	info := append([]byte("B3NM-KEY-v1:"+pairID), hostPub...)
	info = append(info, extPub...)
	kdf := hkdf.New(sha256.New, shared, nil, info)
	if _, err := io.ReadFull(kdf, key[:]); err != nil {
		return key, "", err
	}
	return key, sasCode, nil
}

func makeNonce(direction byte, seq uint64) [12]byte {
	var nonce [12]byte
	nonce[0] = direction // 1 = ext->host, 2 = host->ext
	binary.LittleEndian.PutUint64(nonce[4:], seq)
	return nonce
}

func makeAAD(pairID, op string, seq uint64, direction byte) []byte {
	aad := make([]byte, 0, len(pairID)+len(op)+16)
	aad = append(aad, direction)
	aad = append(aad, pairID...)
	aad = append(aad, 0)
	aad = append(aad, op...)
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], seq)
	aad = append(aad, b[:]...)
	return aad
}

func SealPayload(key [32]byte, pairID, op string, seq uint64, direction byte, plaintext []byte) (string, error) {
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return "", err
	}
	nonce := makeNonce(direction, seq)
	aad := makeAAD(pairID, op, seq, direction)
	ct := gcm.Seal(nil, nonce[:], plaintext, aad)
	return base64.StdEncoding.EncodeToString(ct), nil
}

func OpenPayload(key [32]byte, pairID, op string, seq uint64, direction byte, b64 string) ([]byte, error) {
	ct, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, ErrUnauthorized
	}
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := makeNonce(direction, seq)
	aad := makeAAD(pairID, op, seq, direction)
	pt, err := gcm.Open(nil, nonce[:], ct, aad)
	if err != nil {
		return nil, ErrUnauthorized
	}
	return pt, nil
}

func newPairID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", b), nil
}
