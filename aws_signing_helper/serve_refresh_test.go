package aws_signing_helper

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newTestFileSystemSigner writes a fresh EC key and self-signed certificate to
// a temp dir and returns a FileSystemSigner for them, so the test doesn't
// depend on generated fixtures.
func newTestFileSystemSigner(t *testing.T) (Signer, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "serve-refresh-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	signer, algorithm, err := GetFileSystemSigner(keyPath, certPath, "", false, "")
	if err != nil {
		t.Fatal(err)
	}
	return signer, algorithm
}

// Concurrent credential requests that trigger refreshes must each get a
// complete set of credentials from a single CreateSession response, never the
// access key of one session mixed with the secret or token of another.
func TestServeConcurrentRefreshReturnsConsistentCredentials(t *testing.T) {
	oldMinRefreshInterval := MinRefreshInterval
	MinRefreshInterval = 0 // refresh on every request
	defer func() { MinRefreshInterval = oldMinRefreshInterval }()

	var sessions atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := sessions.Add(1)
		w.WriteHeader(http.StatusCreated)
		// Expires inside the refresh window, so every request refreshes.
		_ = json.NewEncoder(w).Encode(map[string]any{"credentialSet": []any{map[string]any{
			"credentials": map[string]string{
				"accessKeyId":     fmt.Sprintf("AKID-%d", n),
				"secretAccessKey": fmt.Sprintf("SECRET-%d", n),
				"sessionToken":    fmt.Sprintf("TOKEN-%d", n),
				"expiration":      time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
			},
		}}})
	}))
	defer backend.Close()

	opts := &CredentialsOpts{
		RoleArn:           "arn:aws:iam::000000000000:role/TestRole",
		ProfileArnStr:     "arn:aws:rolesanywhere:us-east-1:000000000000:profile/00000000-0000-0000-0000-000000000000",
		TrustAnchorArnStr: "arn:aws:rolesanywhere:us-east-1:000000000000:trust-anchor/00000000-0000-0000-0000-000000000000",
		Endpoint:          backend.URL,
		SessionDuration:   900,
	}
	cred := &RefreshableCred{
		AccessKeyId:     "AKID-0",
		SecretAccessKey: "SECRET-0",
		Token:           "TOKEN-0",
		Code:            REFRESHABLE_CRED_CODE,
		Type:            REFRESHABLE_CRED_TYPE,
		Expiration:      time.Now().Add(time.Minute),
	}
	signer, algorithm := newTestFileSystemSigner(t)
	defer signer.Close()
	_, _, getCredentialsHandler := AllIssuesHandlers(cred, "TestRole", opts, signer, algorithm)

	token := "serve-refresh-test-token"
	if err := InsertToken(token, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	const workers = 16
	const requestsPerWorker = 50
	var mixed atomic.Int64
	var firstMixed atomic.Value
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range requestsPerWorker {
				r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+SECURITY_CREDENTIALS_RESOURCE_PATH_WITH_TRAILING_SLASH+"TestRole", nil)
				r.Header.Set(EC2_METADATA_TOKEN_HEADER, token)
				rec := httptest.NewRecorder()
				getCredentialsHandler(rec, r)

				var got RefreshableCred
				if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
					t.Errorf("status %d, undecodable body %q: %v", rec.Code, rec.Body.String(), err)
					return
				}
				id := strings.TrimPrefix(got.AccessKeyId, "AKID-")
				if got.SecretAccessKey != "SECRET-"+id || got.Token != "TOKEN-"+id {
					mixed.Add(1)
					firstMixed.CompareAndSwap(nil, fmt.Sprintf("%s / %s / %s", got.AccessKeyId, got.SecretAccessKey, got.Token))
				}
			}
		}()
	}
	close(start)
	wg.Wait()

	if n := mixed.Load(); n > 0 {
		t.Fatalf("%d of %d responses mixed credentials from different sessions, e.g. %v", n, workers*requestsPerWorker, firstMixed.Load())
	}
	if sessions.Load() == 0 {
		t.Fatal("expected the handler to refresh credentials")
	}
}
