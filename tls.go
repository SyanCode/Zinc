package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"sync/atomic"
	"time"
)

// certStore garde le certificat courant, rechargeable à chaud (renouvellement Let's Encrypt).
type certStore struct {
	certFile, keyFile string
	cur               atomic.Pointer[tls.Certificate]
}

func (cs *certStore) Reload() error {
	cert, err := tls.LoadX509KeyPair(cs.certFile, cs.keyFile)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(cert.Certificate[0])
	logf("empreinte SHA-256 du certificat: %s", hex.EncodeToString(sum[:]))
	if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil && time.Now().After(leaf.NotAfter) {
		logf("attention: certificat expiré depuis le %s", leaf.NotAfter.Format(time.DateOnly))
	}
	cs.cur.Store(&cert)
	return nil
}

func certMissing(cfg Config) bool {
	_, errC := os.Stat(cfg.CertFile)
	_, errK := os.Stat(cfg.KeyFile)
	return errors.Is(errC, os.ErrNotExist) && errors.Is(errK, os.ErrNotExist)
}

// LoadTLS charge le certificat, ou en génère un auto-signé s'il n'existe pas.
func LoadTLS(cfg Config) (*certStore, *tls.Config, error) {
	if certMissing(cfg) {
		if err := generateSelfSigned(cfg); err != nil {
			return nil, nil, fmt.Errorf("génération du certificat: %w", err)
		}
	}
	cs := &certStore{certFile: cfg.CertFile, keyFile: cfg.KeyFile}
	if err := cs.Reload(); err != nil {
		return nil, nil, err
	}
	min := uint16(tls.VersionTLS12)
	if cfg.TLS13Only {
		min = tls.VersionTLS13
	}
	return cs, &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cs.cur.Load(), nil },
		MinVersion:     min,
		ClientAuth:     tls.RequestClientCert, // certificat client optionnel (SASL EXTERNAL)
		CipherSuites: []uint16{ // TLS 1.2 : uniquement ECDHE + AEAD (TLS 1.3 est géré par Go)
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}, nil
}

func generateSelfSigned(cfg Config) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cfg.Name, Organization: []string{"Zinc"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cfg.Name, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(cfg.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(cfg.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	logf("certificat auto-signé généré (%s) — utilisez un vrai certificat en production", cfg.CertFile)
	return nil
}
