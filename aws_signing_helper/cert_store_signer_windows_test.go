//go:build windows

package aws_signing_helper

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// exportCertContext must not return a certificate that aliases the context's memory,
// which Windows releases when the context is freed or the store is closed.
func TestExportCertContextCopiesEncodedCert(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "exportCertContext test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	// Stand-in for the buffer a CERT_CONTEXT points to.
	encoded := bytes.Clone(der)
	certCtx := &windows.CertContext{
		EncodingType: windows.X509_ASN_ENCODING,
		EncodedCert:  &encoded[0],
		Length:       uint32(len(encoded)),
	}

	cert, err := exportCertContext(certCtx)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate the context's memory being released and reused.
	for i := range encoded {
		encoded[i] = 0
	}

	if !bytes.Equal(cert.Raw, der) {
		t.Fatal("certificate Raw changed after the context's buffer was overwritten")
	}
}

// SECURITY_STATUS is a signed 32-bit LONG, so NCryptSignHash returns NTE_* codes
// as negative values. checkSecurityStatus must still match them; otherwise the
// non-silent retry for keys that need UI never runs.
func TestCheckSecurityStatus(t *testing.T) {
	tests := []struct {
		name string
		code uint32
		want error
	}{
		{"ERROR_SUCCESS", ERROR_SUCCESS, nil},
		{"NTE_BAD_ALGID", NTE_BAD_ALGID, ErrUnsupportedHash},
		{"NTE_SILENT_CONTEXT", NTE_SILENT_CONTEXT, ErrRequiresUI},
		{"NTE_BUFFER_TOO_SMALL", uint32(windows.NTE_BUFFER_TOO_SMALL), securityStatus(windows.NTE_BUFFER_TOO_SMALL)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := checkSecurityStatus(int32(tc.code)); got != tc.want {
				t.Errorf("checkSecurityStatus(%#x) = %v, want %v", tc.code, got, tc.want)
			}
		})
	}
}
