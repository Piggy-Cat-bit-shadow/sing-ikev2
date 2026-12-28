package ikev2

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

func newCertificateAuthenticationTestCredentials(t *testing.T, signer crypto.Signer, dnsName string) *tls.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2027, time.January, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		t.Fatalf("create in-memory certificate: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse in-memory certificate: %v", err)
	}
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  signer,
		Leaf:        certificate,
	}
}

func newCertificateAuthenticationTestRSASigner(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate in-memory RSA key: %v", err)
	}
	return key
}

func newCertificateAuthenticationTestECDSASigner(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate in-memory ECDSA key: %v", err)
	}
	return key
}

var certificateAuthenticationTestAlgorithms = []struct {
	name                    string
	generateSigner          func(*testing.T) crypto.Signer
	invalidSignatureMessage string
}{
	{
		name:                    "rsa",
		generateSigner:          newCertificateAuthenticationTestRSASigner,
		invalidSignatureMessage: "verify legacy RSA certificate authentication signature",
	},
	{
		name:                    "ecdsa-p256",
		generateSigner:          newCertificateAuthenticationTestECDSASigner,
		invalidSignatureMessage: "invalid legacy ECDSA certificate authentication signature",
	},
}

// A peer can authenticate a certificate with a legacy method even when RFC 7427
// generic digital signature authentication was negotiated. The signer here uses the
// legacy method deliberately; this is the client behavior the removed downgrade guard
// rejected before signature verification.
func TestVerifyCertificateAuthenticationAcceptsLegacyWithGenericNegotiated(t *testing.T) {
	signedOctets := []byte("deterministic IKE_AUTH signed octets for legacy certificate authentication")
	for _, algorithm := range certificateAuthenticationTestAlgorithms {
		algorithm := algorithm
		t.Run(algorithm.name, func(t *testing.T) {
			credentials := newCertificateAuthenticationTestCredentials(t, algorithm.generateSigner(t), "legacy-client.test")
			legacy, err := signCertificateAuthentication(credentials, signedOctets, nil, false, rsaSignaturePaddingPKCS1)
			if err != nil {
				t.Fatalf("sign legacy certificate authentication: %v", err)
			}
			if legacy.method == authenticationMethodGenericDigitalSignature {
				t.Fatalf("signer used generic method %d, want a legacy method", legacy.method)
			}
			scheme, err := verifyCertificateAuthentication(credentials.Leaf, signedOctets, legacy, true)
			if err != nil {
				t.Fatalf("legacy method %d with negotiated generic signature was rejected: %v", legacy.method, err)
			}
			if scheme != nil {
				t.Fatalf("legacy method %d returned generic scheme %+v, want nil", legacy.method, scheme)
			}
			if _, err = verifyCertificateAuthentication(credentials.Leaf, signedOctets, legacy, false); err != nil {
				t.Fatalf("legacy method %d without generic negotiation was rejected: %v", legacy.method, err)
			}
		})
	}
}

func TestVerifyCertificateAuthenticationGenericNegotiationControl(t *testing.T) {
	signedOctets := []byte("deterministic IKE_AUTH signed octets for generic certificate authentication")
	credentials := newCertificateAuthenticationTestCredentials(t, newCertificateAuthenticationTestECDSASigner(t), "generic-client.test")
	generic, err := signCertificateAuthentication(
		credentials,
		signedOctets,
		[]signatureHashAlgorithm{signatureHashAlgorithmSHA256},
		true,
		rsaSignaturePaddingPKCS1,
	)
	if err != nil {
		t.Fatalf("sign generic certificate authentication: %v", err)
	}
	if generic.method != authenticationMethodGenericDigitalSignature {
		t.Fatalf("signer method = %d, want generic digital signature", generic.method)
	}
	scheme, err := verifyCertificateAuthentication(credentials.Leaf, signedOctets, generic, true)
	if err != nil {
		t.Fatalf("negotiated generic authentication failed: %v", err)
	}
	if scheme == nil {
		t.Fatal("negotiated generic authentication returned no scheme")
	}
	if _, err = verifyCertificateAuthentication(credentials.Leaf, signedOctets, generic, false); err == nil ||
		!strings.Contains(err.Error(), "generic digital signature authentication was not negotiated in both directions") {
		t.Fatalf("generic method without negotiation error = %v, want negotiation rejection", err)
	}
}

func TestVerifyCertificateAuthenticationRejectsSignatureAndMethodMismatches(t *testing.T) {
	signedOctets := []byte("deterministic IKE_AUTH signed octets for mismatch controls")
	for _, algorithm := range certificateAuthenticationTestAlgorithms {
		algorithm := algorithm
		t.Run(algorithm.name, func(t *testing.T) {
			credentials := newCertificateAuthenticationTestCredentials(t, algorithm.generateSigner(t), "legacy-client.test")
			legacy, err := signCertificateAuthentication(credentials, signedOctets, nil, false, rsaSignaturePaddingPKCS1)
			if err != nil {
				t.Fatalf("sign legacy certificate authentication: %v", err)
			}
			tamperedOctets := append([]byte(nil), signedOctets...)
			tamperedOctets[0] ^= 0x01
			if _, err = verifyCertificateAuthentication(credentials.Leaf, tamperedOctets, legacy, true); err == nil ||
				!strings.Contains(err.Error(), algorithm.invalidSignatureMessage) {
				t.Fatalf("tampered signed octets error = %v, want %q", err, algorithm.invalidSignatureMessage)
			}

			otherCredentials := newCertificateAuthenticationTestCredentials(t, algorithm.generateSigner(t), "legacy-client.test")
			if _, err = verifyCertificateAuthentication(otherCredentials.Leaf, signedOctets, legacy, true); err == nil ||
				!strings.Contains(err.Error(), algorithm.invalidSignatureMessage) {
				t.Fatalf("wrong certificate key error = %v, want %q", err, algorithm.invalidSignatureMessage)
			}
		})
	}

	t.Run("ecdsa-curve-method-mismatch", func(t *testing.T) {
		credentials := newCertificateAuthenticationTestCredentials(t, newCertificateAuthenticationTestECDSASigner(t), "legacy-client.test")
		authentication := &authenticationPayload{
			method:             authenticationMethodECDSASHA384P384,
			authenticationData: make([]byte, 96),
		}
		if _, err := verifyCertificateAuthentication(credentials.Leaf, signedOctets, authentication, true); err == nil ||
			!strings.Contains(err.Error(), "legacy ECDSA authentication method does not match the certificate curve") {
			t.Fatalf("curve/method mismatch error = %v, want method-curve rejection", err)
		}
	})

	t.Run("truncated-generic-authentication", func(t *testing.T) {
		credentials := newCertificateAuthenticationTestCredentials(t, newCertificateAuthenticationTestECDSASigner(t), "legacy-client.test")
		authentication := &authenticationPayload{
			method:             authenticationMethodGenericDigitalSignature,
			authenticationData: []byte{1},
		}
		if _, err := verifyCertificateAuthentication(credentials.Leaf, signedOctets, authentication, true); err == nil ||
			!strings.Contains(err.Error(), "truncated generic digital signature authentication data") {
			t.Fatalf("truncated generic authentication error = %v, want truncation rejection", err)
		}
	})
}

func TestVerifyCertificateIdentityMatchesAndRejects(t *testing.T) {
	credentials := newCertificateAuthenticationTestCredentials(t, newCertificateAuthenticationTestECDSASigner(t), "legacy-client.test")
	identity := func(host string) *identificationPayload {
		return &identificationPayload{identificationType: identificationTypeFQDN, data: []byte(host)}
	}
	if err := verifyCertificateIdentity(credentials.Leaf, identity("legacy-client.test")); err != nil {
		t.Fatalf("matching FQDN identity was rejected: %v", err)
	}
	if err := verifyCertificateIdentity(credentials.Leaf, identity("other-client.test")); err == nil ||
		!strings.Contains(err.Error(), "match IKE FQDN identity to certificate") {
		t.Fatalf("mismatched FQDN identity error = %v, want identity rejection", err)
	}
}
