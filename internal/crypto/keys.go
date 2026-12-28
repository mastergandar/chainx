package crypto

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"chainx/internal/model"
)

// GenerateRealityKeypair generates an X25519 keypair encoded in base64 raw URL format,
// matching the output format expected by Xray-core's realitySettings.
func GenerateRealityKeypair() (privateKey string, publicKey string, err error) {
	curve := ecdh.X25519()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate x25519 key: %w", err)
	}
	pub := priv.PublicKey()
	return base64.RawURLEncoding.EncodeToString(priv.Bytes()),
		base64.RawURLEncoding.EncodeToString(pub.Bytes()),
		nil
}

// EnsureSelfSignedCert loads an existing self-signed certificate pair or creates a new
// ECDSA P-256 certificate with SAN set to sni, returning its colon-less SHA-256 hex pin.
func EnsureSelfSignedCert(certPath, keyPath, sni string) (string, error) {
	if certPEM, err := os.ReadFile(certPath); err == nil {
		if _, err := os.Stat(keyPath); err == nil {
			if fp, err := certFingerprintFromPEM(certPEM); err == nil {
				return fp, nil
			}
		}
	}

	if sni == "" {
		sni = "addons.mozilla.org"
	}

	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return "", fmt.Errorf("mkdir cert dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return "", fmt.Errorf("mkdir key dir: %w", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate ecdsa key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", fmt.Errorf("generate serial: %w", err)
	}

	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: sni,
		},
		DNSNames:              []string{sni},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", fmt.Errorf("create certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", fmt.Errorf("marshal ec key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return "", fmt.Errorf("write cert: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return "", fmt.Errorf("write key: %w", err)
	}

	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

func certFingerprintFromPEM(certPEM []byte) (string, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", fmt.Errorf("invalid certificate PEM")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

// InspectCert parses an x509 PEM certificate file and returns metadata for UI/sync.
func InspectCert(certPath string) model.CertInfo {
	if certPath == "" {
		return model.CertInfo{Exists: false}
	}
	data, err := os.ReadFile(certPath)
	if err != nil {
		return model.CertInfo{Exists: false}
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return model.CertInfo{Exists: false}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return model.CertInfo{Exists: false}
	}
	sum := sha256.Sum256(block.Bytes)
	issuer := cert.Issuer.CommonName
	if issuer == "" && len(cert.Issuer.Organization) > 0 {
		issuer = strings.Join(cert.Issuer.Organization, ", ")
	}
	selfSigned := cert.Issuer.String() == cert.Subject.String() || cert.CheckSignatureFrom(cert) == nil
	daysLeft := int(time.Until(cert.NotAfter).Hours() / 24)
	return model.CertInfo{
		Exists:     true,
		SelfSigned: selfSigned,
		Subject:    cert.Subject.CommonName,
		Issuer:     issuer,
		DNSNames:   cert.DNSNames,
		NotBefore:  cert.NotBefore.UTC().Format("2006-01-02 15:04 UTC"),
		NotAfter:   cert.NotAfter.UTC().Format("2006-01-02 15:04 UTC"),
		DaysLeft:   daysLeft,
		SHA256:     hex.EncodeToString(sum[:]),
	}
}

// NewUUID generates a random RFC 4122 v4 UUID.
func NewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// NewShortID returns an 8-byte hex Reality shortId.
func NewShortID() string {
	return randomHex(8)
}

// NewToken returns a random URL-safe hex token of 24 chars (12 bytes) with optional prefix.
func NewToken(prefix string) string {
	return prefix + randomHex(12)
}

// NewPassword returns a readable random password string.
func NewPassword(length int) string {
	const alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, length)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

func randomHex(numBytes int) string {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// HashPassword computes a salted SHA-256 hash stored as "salt$hex".
func HashPassword(password string) string {
	salt := randomHex(16)
	sum := sha256.Sum256([]byte(salt + ":" + password))
	return salt + "$" + hex.EncodeToString(sum[:])
}

// VerifyPassword compares a plaintext password with a "salt$hex" hash in constant time.
func VerifyPassword(password, stored string) bool {
	parts := strings.SplitN(stored, "$", 2)
	if len(parts) != 2 {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + ":" + password))
	got := hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(parts[1])) == 1
}

// DeriveCredential deterministically derives a UUID-like credential for a user+chain pair
// so server-side chains share base ports without opening extra firewall ports.
func DeriveCredential(userUUID, chainID string) string {
	sum := sha256.Sum256([]byte("chainx:" + userUUID + ":" + chainID))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// DeriveAuth derives a compact HY2 auth token for a user+chain pair.
func DeriveAuth(userAuth, chainID string) string {
	sum := sha256.Sum256([]byte("chainx-hy2:" + userAuth + ":" + chainID))
	return hex.EncodeToString(sum[:12])
}
