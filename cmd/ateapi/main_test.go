// Copyright 2026 The Agent Substrate Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/cmd/ateapi/internal/apiauthn"
	"go.ate.dev/substrate/cmd/ateapi/internal/ateletauth"
	"go.ate.dev/substrate/internal/apierror"
	"go.ate.dev/substrate/internal/installdefaults"
	"go.ate.dev/substrate/internal/principal"
	"go.ate.dev/substrate/internal/substratex509"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
)

func TestConnectStoreRequiresPostgresReadWriteConnectionString(t *testing.T) {
	oldDSN := *postgresReadWriteConnectionString
	t.Cleanup(func() {
		*postgresReadWriteConnectionString = oldDSN
	})
	*postgresReadWriteConnectionString = ""

	_, err := connectStore(context.Background())
	if err == nil || !strings.Contains(err.Error(), "--postgres-read-write-connection-string is required") {
		t.Fatalf("connectStore() error = %v, want missing-connection-string error", err)
	}
}

func TestLoadFlagsFromEnvResolvesPostgresSourcesOnce(t *testing.T) {
	oldRuntime, oldDDL := *postgresReadWriteConnectionString, *postgresOwnerConnectionString
	oldRuntimeRole, oldDDLRole := *postgresReadWriteRole, *postgresOwnerRole
	t.Cleanup(func() {
		*postgresReadWriteConnectionString = oldRuntime
		*postgresOwnerConnectionString = oldDDL
		*postgresReadWriteRole = oldRuntimeRole
		*postgresOwnerRole = oldDDLRole
	})
	*postgresReadWriteConnectionString = "@env"
	*postgresOwnerConnectionString = "@env"
	*postgresReadWriteRole = "@env"
	*postgresOwnerRole = "@env"
	t.Setenv("ATE_API_POSTGRES_READ_WRITE_CONNECTION_STRING", "runtime-a")
	t.Setenv("ATE_API_POSTGRES_OWNER_CONNECTION_STRING", "ddl-a")
	t.Setenv("ATE_API_POSTGRES_READ_WRITE_ROLE", "runtime-role")
	t.Setenv("ATE_API_POSTGRES_OWNER_ROLE", "ddl-role")

	if err := loadFlagsFromEnv(); err != nil {
		t.Fatal(err)
	}
	if *postgresReadWriteConnectionString != "runtime-a" || *postgresOwnerConnectionString != "ddl-a" ||
		*postgresReadWriteRole != "runtime-role" || *postgresOwnerRole != "ddl-role" {
		t.Fatalf("resolved values = %q, %q, %q, %q", *postgresReadWriteConnectionString, *postgresOwnerConnectionString, *postgresReadWriteRole, *postgresOwnerRole)
	}
	t.Setenv("ATE_API_POSTGRES_READ_WRITE_CONNECTION_STRING", "runtime-b")
	t.Setenv("ATE_API_POSTGRES_OWNER_CONNECTION_STRING", "ddl-b")
	if err := loadFlagsFromEnv(); err != nil {
		t.Fatal(err)
	}
	if *postgresReadWriteConnectionString != "runtime-a" || *postgresOwnerConnectionString != "ddl-a" {
		t.Fatal("environment-backed connection strings changed after startup resolution")
	}
}

func TestLoadFlagsFromEnvPoolMaxConns(t *testing.T) {
	old := *postgresPoolMaxConns
	t.Cleanup(func() { *postgresPoolMaxConns = old })
	t.Setenv("ATE_API_POSTGRES_POOL_MAX_CONNS", "20")
	if err := loadFlagsFromEnv(); err != nil {
		t.Fatal(err)
	}
	if *postgresPoolMaxConns != 20 {
		t.Fatalf("pool max connections = %d, want 20", *postgresPoolMaxConns)
	}
	t.Setenv("ATE_API_POSTGRES_POOL_MAX_CONNS", "invalid")
	if err := loadFlagsFromEnv(); err == nil || !strings.Contains(err.Error(), "ATE_API_POSTGRES_POOL_MAX_CONNS must be a positive integer") {
		t.Fatalf("loadFlagsFromEnv() error = %v, want pool-size validation", err)
	}
}

func TestValidateActorJWTIssuer(t *testing.T) {
	for _, tt := range []struct {
		issuer  string
		wantErr bool
	}{
		{issuer: "", wantErr: true},
		{issuer: "http://idp.example.com", wantErr: true},
		{issuer: "https://idp.ate-system.svc"},
		{issuer: "https://idp.example.com/prod"},
		{issuer: "https:///prod", wantErr: true},
		{issuer: "https://user@idp.example.com", wantErr: true},
		{issuer: "https://idp.example.com?env=prod", wantErr: true},
		{issuer: "https://idp.example.com#prod", wantErr: true},
	} {
		err := validateActorJWTIssuer(tt.issuer)
		if gotErr := err != nil; gotErr != tt.wantErr {
			t.Errorf("validateActorJWTIssuer(%q) = %v, want error %t", tt.issuer, err, tt.wantErr)
		}
	}
}

func TestLoadFlagsFromEnvActorJWTIssuer(t *testing.T) {
	old := *actorJWTIssuer
	t.Cleanup(func() { *actorJWTIssuer = old })
	*actorJWTIssuer = "@env"
	t.Setenv("ATE_API_ACTOR_JWT_ISSUER", "https://idp.example.com")

	if err := loadFlagsFromEnv(); err != nil {
		t.Fatal(err)
	}
	if *actorJWTIssuer != "https://idp.example.com" {
		t.Errorf("--actor-jwt-issuer = %q, want %q", *actorJWTIssuer, "https://idp.example.com")
	}
}

func TestLoadFlagsFromEnvSnapshotLocation(t *testing.T) {
	old := *snapshotLocation
	t.Cleanup(func() { *snapshotLocation = old })
	*snapshotLocation = "@env"
	t.Setenv("ATE_API_SNAPSHOT_LOCATION", "gs://ate-snapshots/prefix/")

	if err := loadFlagsFromEnv(); err != nil {
		t.Fatal(err)
	}
	if *snapshotLocation != "gs://ate-snapshots/prefix/" {
		t.Errorf("--snapshot-location = %q, want %q", *snapshotLocation, "gs://ate-snapshots/prefix/")
	}
}

func TestPostgresConnectionAttrNeverLogsThePassword(t *testing.T) {
	const password = "hunter2-very-secret"
	render := func(connString string) string {
		var buf bytes.Buffer
		slog.New(slog.NewJSONHandler(&buf, nil)).LogAttrs(context.Background(), slog.LevelInfo, "Final flag values", postgresConnectionAttr("postgres-connection-string", connString))
		return buf.String()
	}

	for name, connString := range map[string]string{
		"uri":   "postgresql://ateapi:" + password + "@db.example.internal:5433/atepg?sslmode=disable",
		"libpq": "host=db.example.internal port=5433 user=ateapi password=" + password + " dbname=atepg sslmode=disable",
		// A password with URI-reserved characters is percent-encoded in the
		// string; neither the encoded nor the decoded form may appear.
		"uri_percent_encoded": "postgresql://ateapi:" + url.QueryEscape(password+"/#@:?") + "@db.example.internal:5433/atepg?sslmode=disable",
		"libpq_quoted":        "host=db.example.internal port=5433 user=ateapi password='" + password + " with space' dbname=atepg sslmode=disable",
	} {
		t.Run(name, func(t *testing.T) {
			got := render(connString)
			if strings.Contains(got, password) {
				t.Fatalf("log line contains the password: %s", got)
			}
			for _, want := range []string{`"host":"db.example.internal"`, `"port":5433`, `"database":"atepg"`, `"user":"ateapi"`, `"password-set":true`, `"tls":false`} {
				if !strings.Contains(got, want) {
					t.Errorf("log line missing %s: %s", want, got)
				}
			}
		})
	}

	t.Run("tls", func(t *testing.T) {
		got := render("postgresql://ateapi:" + password + "@db.example.internal:5432/atepg?sslmode=require")
		if strings.Contains(got, password) || !strings.Contains(got, `"tls":true`) {
			t.Errorf("expected tls true and no password: %s", got)
		}
	})

	t.Run("passwordless", func(t *testing.T) {
		got := render("postgresql://postgres@postgres.ate-system.svc:5432/atepg?sslmode=disable")
		if !strings.Contains(got, `"password-set":false`) {
			t.Errorf("expected password-set false: %s", got)
		}
	})

	t.Run("unparseable", func(t *testing.T) {
		raw := "postgresql://ateapi:" + password + "@[broken"
		got := render(raw)
		if strings.Contains(got, password) || strings.Contains(got, raw) {
			t.Fatalf("log line echoes an unparseable connection string: %s", got)
		}
		if !strings.Contains(got, `"postgres-connection-string":"<invalid pg connection string>"`) {
			t.Errorf("expected the unparseable marker: %s", got)
		}
	})

	t.Run("empty", func(t *testing.T) {
		if got := render(""); !strings.Contains(got, `"postgres-connection-string":""`) {
			t.Errorf("expected empty marker: %s", got)
		}
	})
}

// TestLogFlagValuesDoesNotLogThePostgresPassword goes through the real startup
// log call, so a change at the call site (logging the flag directly again)
// fails here even if the helper stays correct.
func TestLogFlagValuesDoesNotLogThePostgresPassword(t *testing.T) {
	const password = "hunter2-very-secret"
	origReadWrite, origOwner := *postgresReadWriteConnectionString, *postgresOwnerConnectionString
	t.Cleanup(func() {
		*postgresReadWriteConnectionString = origReadWrite
		*postgresOwnerConnectionString = origOwner
	})
	*postgresReadWriteConnectionString = "postgresql://runtime:" + password + "@db.example.internal:5432/atepg?sslmode=disable"
	*postgresOwnerConnectionString = "postgresql://owner:" + password + "@db.example.internal:5432/atepg?sslmode=disable"

	var buf bytes.Buffer
	origLogger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(origLogger) })
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))

	logFlagValues(context.Background())

	got := buf.String()
	if !strings.Contains(got, `"msg":"Final flag values"`) {
		t.Fatalf("startup line not emitted: %s", got)
	}
	if strings.Contains(got, password) {
		t.Fatalf("startup line contains the database password: %s", got)
	}
	for _, key := range []string{"postgres-read-write-connection-string", "postgres-owner-connection-string"} {
		if !strings.Contains(got, `"`+key+`":{"host":"db.example.internal"`) {
			t.Errorf("startup line missing the structured %s summary: %s", key, got)
		}
	}
}

func TestBuildServerTLSConfigWithoutCACertsAllowsCertlessClients(t *testing.T) {
	cfg, err := buildServerTLSConfig(context.Background(), "/nonexistent-cred-bundle.pem", "", "")
	if err != nil {
		t.Fatalf("buildServerTLSConfig() error = %v", err)
	}
	if cfg.GetConfigForClient != nil {
		t.Fatalf("buildServerTLSConfig() with no CA path set GetConfigForClient, want nil (no client-cert verification configured)")
	}
}

func TestBuildServerTLSConfigRejectsUnreadableCACerts(t *testing.T) {
	_, err := buildServerTLSConfig(context.Background(), "/nonexistent-cred-bundle.pem", filepath.Join(t.TempDir(), "absent.pem"), "")
	if err == nil {
		t.Fatalf("buildServerTLSConfig() error = nil, want an error for a missing CA file")
	}
}

// TestBuildServerTLSConfigReloadsCACertsWithoutRestart verifies that a
// pod-identity CA rotation on disk is picked up by the next handshake, not
// frozen at the config's construction.
func TestBuildServerTLSConfigReloadsCACertsWithoutRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trust-bundle.pem")
	writeCA(t, path, "ca-one")

	cfg, err := buildServerTLSConfig(context.Background(), "/nonexistent-cred-bundle.pem", path, "")
	if err != nil {
		t.Fatalf("buildServerTLSConfig() error = %v", err)
	}
	if cfg.GetConfigForClient == nil {
		t.Fatalf("buildServerTLSConfig() with a CA path did not set GetConfigForClient")
	}

	before, err := cfg.GetConfigForClient(nil)
	if err != nil {
		t.Fatalf("GetConfigForClient() first call error = %v", err)
	}

	writeCA(t, path, "ca-two")

	after, err := cfg.GetConfigForClient(nil)
	if err != nil {
		t.Fatalf("GetConfigForClient() second call error = %v", err)
	}

	if before.ClientCAs.Equal(after.ClientCAs) {
		t.Fatalf("GetConfigForClient() returned the same trust pool after the CA file changed, want the rotated one")
	}
}

func TestBuildServerTLSConfigExtraClientCAOptionalAndReloadable(t *testing.T) {
	dir := t.TempDir()
	podCAPath := filepath.Join(dir, "pod-ca.pem")
	writeCA(t, podCAPath, "pod-ca")

	t.Run("missing extra CA file succeeds and reloads when populated or removed", func(t *testing.T) {
		extraPath := filepath.Join(dir, "missing-extra-ca.pem")
		cfg, err := buildServerTLSConfig(context.Background(), "/nonexistent-cred-bundle.pem", podCAPath, extraPath)
		if err != nil {
			t.Fatalf("buildServerTLSConfig() with missing extra CA error = %v", err)
		}
		podOnly, err := cfg.GetConfigForClient(nil)
		if err != nil {
			t.Fatalf("GetConfigForClient() before extra CA exists error = %v", err)
		}

		// Populating the optional file adds the extra CA without restarting.
		writeCA(t, extraPath, "extra-ca-one")
		withExtraOne, err := cfg.GetConfigForClient(nil)
		if err != nil {
			t.Fatalf("GetConfigForClient() after creating extra CA error = %v", err)
		}
		if podOnly.ClientCAs.Equal(withExtraOne.ClientCAs) {
			t.Fatalf("GetConfigForClient() did not add newly created extra CA")
		}

		// Rotating the extra CA updates the combined pool.
		writeCA(t, extraPath, "extra-ca-two")
		withExtraTwo, err := cfg.GetConfigForClient(nil)
		if err != nil {
			t.Fatalf("GetConfigForClient() after rotating extra CA error = %v", err)
		}
		if withExtraOne.ClientCAs.Equal(withExtraTwo.ClientCAs) {
			t.Fatalf("GetConfigForClient() did not pick up rotated extra CA")
		}

		// Removing the extra CA drops it immediately.
		if err := os.Remove(extraPath); err != nil {
			t.Fatalf("Remove(%s) error = %v", extraPath, err)
		}
		afterRemove, err := cfg.GetConfigForClient(nil)
		if err != nil {
			t.Fatalf("GetConfigForClient() after removing extra CA error = %v", err)
		}
		if !podOnly.ClientCAs.Equal(afterRemove.ClientCAs) {
			t.Fatalf("GetConfigForClient() still included extra CA after removal")
		}
	})

	t.Run("empty and whitespace-only extra CA files succeed", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			content string
		}{
			{name: "zero-byte", content: ""},
			{name: "whitespace-only", content: "  \n\t\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				extraPath := filepath.Join(dir, tc.name+".pem")
				if err := os.WriteFile(extraPath, []byte(tc.content), 0o600); err != nil {
					t.Fatalf("WriteFile(%s) error = %v", extraPath, err)
				}
				cfg, err := buildServerTLSConfig(context.Background(), "/nonexistent-cred-bundle.pem", podCAPath, extraPath)
				if err != nil {
					t.Fatalf("buildServerTLSConfig() error = %v", err)
				}
				if _, err := cfg.GetConfigForClient(nil); err != nil {
					t.Fatalf("GetConfigForClient() error = %v", err)
				}
			})
		}
	})

	t.Run("corrupt non-empty extra CA file fails startup", func(t *testing.T) {
		extraPath := filepath.Join(dir, "corrupt-extra-ca.pem")
		if err := os.WriteFile(extraPath, []byte("not-a-pem-cert"), 0o600); err != nil {
			t.Fatalf("WriteFile(%s) error = %v", extraPath, err)
		}
		if _, err := buildServerTLSConfig(context.Background(), "/nonexistent-cred-bundle.pem", podCAPath, extraPath); err == nil {
			t.Fatalf("buildServerTLSConfig() error = nil, want error for corrupt extra CA")
		}
	})
}

type capturePrincipalServer struct {
	ateapi.UnimplementedControlServer
	ateletSPIFFEID string
	lastPrincipal  principal.PrincipalInfo
	lastAteletErr  error
}

func (s *capturePrincipalServer) GetAtespace(ctx context.Context, _ *ateapi.GetAtespaceRequest) (*ateapi.Atespace, error) {
	p, _ := principal.FromContext(ctx)
	s.lastPrincipal = p
	_, s.lastAteletErr = ateletauth.Authenticate(ctx, s.ateletSPIFFEID)
	return &ateapi.Atespace{}, nil
}

type testCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	pemData []byte
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate() error = %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate() error = %v", err)
	}
	return &testCA{
		cert:    cert,
		key:     key,
		pemData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

func (ca *testCA) issueServerBundle(t *testing.T, path string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("CreateCertificate() error = %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey() error = %v", err)
	}
	var buf bytes.Buffer
	_ = pem.Encode(&buf, &pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("WriteFile(%s) error = %v", path, err)
	}
}

func (ca *testCA) issueClientCert(t *testing.T, spiffeURI string, podIdentity *substratex509.PodIdentity) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	u, err := url.Parse(spiffeURI)
	if err != nil {
		t.Fatalf("url.Parse(%q) error = %v", spiffeURI, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: spiffeURI},
		URIs:         []*url.URL{u},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if podIdentity != nil {
		if err := substratex509.AddPodIdentityToCertificate(podIdentity, tmpl); err != nil {
			t.Fatalf("AddPodIdentityToCertificate() error = %v", err)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("CreateCertificate() error = %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

func TestServerCredsMTLSExtraClientCATrustSeparation(t *testing.T) {
	dir := t.TempDir()
	serverCA := newTestCA(t, "server-ca")
	podCA := newTestCA(t, "pod-identity-ca")
	extraCA := newTestCA(t, "spire-extra-ca")
	untrustedCA := newTestCA(t, "untrusted-ca")

	serverBundlePath := filepath.Join(dir, "server-bundle.pem")
	serverCA.issueServerBundle(t, serverBundlePath)

	podCAPath := filepath.Join(dir, "pod-ca.pem")
	if err := os.WriteFile(podCAPath, podCA.pemData, 0o600); err != nil {
		t.Fatalf("WriteFile(%s) error = %v", podCAPath, err)
	}
	// Start with a missing extra CA file to prove startup succeeds and dynamic
	// reload activates extra client CAs later without restarting the server.
	extraCAPath := filepath.Join(dir, "extra-ca.pem")

	serverCreds, err := buildServerCredsFromPaths(context.Background(), serverBundlePath, podCAPath, extraCAPath)
	if err != nil {
		t.Fatalf("buildServerCredsFromPaths() error = %v", err)
	}

	ateletID := installdefaults.AteletSPIFFEID(installdefaults.SystemNamespace)
	svc := &capturePrincipalServer{ateletSPIFFEID: ateletID}
	authCfg := apiauthn.ServerConfig{
		JWTProviders: []apiauthn.JWTProvider{{
			Name:   "test",
			Issuer: "https://issuer.example",
			Verify: func(context.Context, string) (string, error) { return "", os.ErrPermission },
		}},
	}
	srv := grpc.NewServer(
		grpc.Creds(serverCreds),
		grpc.UnaryInterceptor(apiauthn.UnaryServerInterceptor(authCfg)),
	)
	ateapi.RegisterControlServer(srv, svc)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(serverCA.cert)

	callWithCert := func(t *testing.T, clientCert tls.Certificate) error {
		t.Helper()
		clientCreds := credentials.NewTLS(&tls.Config{
			RootCAs:      serverRoots,
			ServerName:   "localhost",
			Certificates: []tls.Certificate{clientCert},
		})
		conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(clientCreds))
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err = ateapi.NewControlClient(conn).GetAtespace(ctx, &ateapi.GetAtespaceRequest{})
		return err
	}

	podIdentityExt := &substratex509.PodIdentity{
		Namespace:          installdefaults.SystemNamespace,
		ServiceAccountName: installdefaults.AteletServiceAccount,
		ServiceAccountUID:  "sa-uid",
		PodName:            "atelet-abc",
		PodUID:             "pod-uid",
		NodeName:           "node-1",
		NodeUID:            "node-uid",
	}

	// 1. Before extra CA file exists, pod-identity mTLS works and extra CA fails.
	podAteletCert := podCA.issueClientCert(t, ateletID, podIdentityExt)
	if err := callWithCert(t, podAteletCert); err != nil {
		t.Fatalf("pod-identity mTLS call before extra CA exists failed: %v", err)
	}
	wantPodAtelet := principal.PrincipalInfo{
		ID:          ateletID,
		Kind:        principal.KindMTLS,
		TrustSource: principal.TrustSourcePodIdentity,
	}
	if svc.lastPrincipal != wantPodAtelet {
		t.Errorf("pod-identity principal = %+v, want %+v", svc.lastPrincipal, wantPodAtelet)
	}
	if svc.lastAteletErr != nil {
		t.Errorf("ateletauth.Authenticate() for pod-identity atelet = %v, want nil", svc.lastAteletErr)
	}

	brainID := "spiffe://example.org/ns/brains/sa/my-brain"
	extraBrainCert := extraCA.issueClientCert(t, brainID, nil)
	if err := callWithCert(t, extraBrainCert); err == nil {
		t.Fatalf("extra-CA call succeeded before extra CA file existed, want TLS rejection")
	}

	// 2. Populate extra CA bundle on disk; next connection picks it up.
	if err := os.WriteFile(extraCAPath, extraCA.pemData, 0o600); err != nil {
		t.Fatalf("WriteFile(%s) error = %v", extraCAPath, err)
	}

	if err := callWithCert(t, extraBrainCert); err != nil {
		t.Fatalf("extra-CA Brain call failed after writing extra CA bundle: %v", err)
	}
	wantBrain := principal.PrincipalInfo{
		ID:          brainID,
		Kind:        principal.KindMTLS,
		TrustSource: principal.TrustSourceExtraClient,
	}
	if svc.lastPrincipal != wantBrain {
		t.Errorf("extra-CA Brain principal = %+v, want %+v", svc.lastPrincipal, wantBrain)
	}

	// 3. Extra-CA certs claiming Substrate system principals (controller and
	// atelet with forged PodIdentity extension) are tagged as extra-client and
	// ateletauth rejects the spoofed atelet.
	controllerID := installdefaults.ControllerSPIFFEID(installdefaults.SystemNamespace)
	spoofedControllerCert := extraCA.issueClientCert(t, controllerID, nil)
	if err := callWithCert(t, spoofedControllerCert); err != nil {
		t.Fatalf("extra-CA spoofed controller mTLS handshake failed unexpectedly: %v", err)
	}
	wantSpoofedController := principal.PrincipalInfo{
		ID:          controllerID,
		Kind:        principal.KindMTLS,
		TrustSource: principal.TrustSourceExtraClient,
	}
	if svc.lastPrincipal != wantSpoofedController {
		t.Errorf("spoofed controller principal = %+v, want %+v", svc.lastPrincipal, wantSpoofedController)
	}

	spoofedAteletCert := extraCA.issueClientCert(t, ateletID, podIdentityExt)
	if err := callWithCert(t, spoofedAteletCert); err != nil {
		t.Fatalf("extra-CA spoofed atelet mTLS handshake failed unexpectedly: %v", err)
	}
	wantSpoofedAtelet := principal.PrincipalInfo{
		ID:          ateletID,
		Kind:        principal.KindMTLS,
		TrustSource: principal.TrustSourceExtraClient,
	}
	if svc.lastPrincipal != wantSpoofedAtelet {
		t.Errorf("spoofed atelet principal = %+v, want %+v", svc.lastPrincipal, wantSpoofedAtelet)
	}
	if got := apierror.Code(svc.lastAteletErr); got != codes.PermissionDenied {
		t.Errorf("ateletauth.Authenticate() for extra-CA spoofed atelet: code = %v (err = %v), want PermissionDenied", got, svc.lastAteletErr)
	}

	// 4. Pod-identity cert still gets TrustSourcePodIdentity when extra CA is active.
	if err := callWithCert(t, podAteletCert); err != nil {
		t.Fatalf("pod-identity atelet call with extra CA active failed: %v", err)
	}
	if svc.lastPrincipal != wantPodAtelet {
		t.Errorf("pod-identity principal with extra CA active = %+v, want %+v", svc.lastPrincipal, wantPodAtelet)
	}
	if svc.lastAteletErr != nil {
		t.Errorf("ateletauth.Authenticate() for pod-identity atelet with extra CA active = %v, want nil", svc.lastAteletErr)
	}

	// 5. Untrusted CA is still rejected.
	untrustedCert := untrustedCA.issueClientCert(t, brainID, nil)
	if err := callWithCert(t, untrustedCert); err == nil {
		t.Fatalf("untrusted CA call succeeded, want TLS rejection")
	}
}

// writeCA writes a fresh self-signed certificate (distinguished by cn) to
// path, suitable for AppendCertsFromPEM.
func writeCA(t *testing.T, path, cn string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate() error = %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("WriteFile(%s) error = %v", path, err)
	}
}

func TestRejectStorageEnv(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value *string // nil leaves the variable unset
		want  bool    // an error naming the sidecar
	}{
		{name: "unset", value: nil, want: false},
		{name: "s3", value: ptr("s3"), want: true},
		// The old manifests set the default explicitly, so a stale patch
		// can carry it.
		{name: "gcs", value: ptr("gcs"), want: true},
		{name: "empty", value: ptr(""), want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// t.Setenv restores the variable after the subtest, which also
			// undoes the Unsetenv.
			t.Setenv("ATE_STORAGE_BACKEND", "")
			os.Unsetenv("ATE_STORAGE_BACKEND")
			if tc.value != nil {
				os.Setenv("ATE_STORAGE_BACKEND", *tc.value)
			}
			err := rejectStorageEnv()
			if got := err != nil && strings.Contains(err.Error(), "objectstore-plugin sidecar"); got != tc.want {
				t.Errorf("rejectStorageEnv() = %v, want error naming the sidecar: %t", err, tc.want)
			}
		})
	}
}

func ptr(s string) *string { return &s }
