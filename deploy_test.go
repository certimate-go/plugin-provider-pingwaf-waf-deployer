package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/certimate-go/certimate/pkg/plugin"
)

const (
	first  = "10000000-1111-4111-8111-111111111111"
	second = "20000000-2222-4222-8222-222222222222"
	other  = "30000000-3333-4333-8333-333333333333"
)

func TestWAFProviderOwnsPingWAFAccess(t *testing.T) {
	d := new(deployer)
	meta, err := d.GetMetadata(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if meta.ProviderType != "pingwaf-waf" || meta.AccessProviderType != "pingwaf" {
		t.Fatalf("unexpected deployment and access IDs: %q, %q", meta.ProviderType, meta.AccessProviderType)
	}
	schema, err := d.GetConfigSchema(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for want, raw := range map[string][]byte{
		meta.ProviderType:       schema.ProviderSchemaJSON,
		meta.AccessProviderType: schema.AccessSchemaJSON,
	} {
		var envelope struct {
			Provider string `json:"provider"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			t.Fatal(err)
		}
		if envelope.Provider != want {
			t.Errorf("schema provider = %q, want %q", envelope.Provider, want)
		}
	}
}

func testRequest(t *testing.T) *plugin.Request {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"EXAMPLE.org", "*.example.org", "example.org"},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &plugin.Request{
		Capability: plugin.CapabilityDeploy,
		Deploy:     &plugin.DeployPayload{CertificatePEM: string(pemCert), PrivateKeyPEM: "private-material"},
	}
}

// Exercise the plugin boundary with the same JSON and HTTP payloads as a workflow.
func servePingWAF(t *testing.T, req *plugin.Request, handle http.HandlerFunc) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /proxy/api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var credentials map[string]string
		if json.NewDecoder(r.Body).Decode(&credentials) != nil || len(credentials) != 2 ||
			credentials["email"] != "me@example.org" || credentials["password"] != "fixture-password" || r.Header.Get("Authorization") != "" {
			t.Error("incorrect login request")
		}
		fmt.Fprint(w, `{"access_token":"fixture-token"}`)
	})
	mux.HandleFunc("/proxy/api/v1/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Error("missing bearer token")
		}
		if r.Method != http.MethodGet {
			var data map[string]string
			if json.NewDecoder(r.Body).Decode(&data) != nil || len(data) != 2 ||
				data["cert_pem"] != req.Deploy.CertificatePEM || data["key_pem"] != req.Deploy.PrivateKeyPEM {
				t.Error("incorrect certificate upload")
			}
		}
		handle(w, r)
	})
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	req.AccessConfigJSON = fmt.Sprintf(`{"serverUrl":"%s/proxy/","email":"me@example.org","password":"fixture-password","allowInsecureConnections":true}`, server.URL)
}

func TestAutomaticMatchAcrossPages(t *testing.T) {
	req := testRequest(t)
	var calls []string
	servePingWAF(t, req, func(w http.ResponseWriter, r *http.Request) {
		route := strings.TrimPrefix(r.URL.Path, "/proxy/api/v1/certificates")
		calls = append(calls, r.Method+route)
		switch r.Method + route {
		case http.MethodGet:
			if r.URL.Query().Get("page_size") != "200" {
				t.Error("invalid page size")
			}
			switch r.URL.Query().Get("page") {
			case "1":
				fmt.Fprintf(w, `{"items":[{"id":%q,"domain":"example.org,*.example.org"},{"id":%q,"domain":"example.org"}],"page":1,"total":3}`, first, other)
			case "2":
				fmt.Fprintf(w, `{"items":[{"id":%q,"domain":"example.org,*.example.org"}],"page":2,"total":3}`, second)
			default:
				t.Error("unexpected page")
			}
		case "PUT/" + first, "PUT/" + second:
			fmt.Fprintf(w, `{"id":%q}`, route[1:])
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	})
	res, err := new(deployer).Process(t.Context(), req, nil)
	if err != nil || res == nil || res.Deploy == nil || !slices.Equal(calls, []string{"GET", "GET", "PUT/" + first, "PUT/" + second}) {
		t.Fatalf("calls %v, error %v", calls, err)
	}
}

func TestCreateOnlyAfterCompleteListing(t *testing.T) {
	for _, tc := range []struct {
		name, list, config string
		create             bool
	}{
		{"default", `{"items":[],"total":0}`, "{}", true},
		{"disabled", `{"items":[],"total":0}`, `{"autoCreateWhenNotMatch":false}`, false},
		{"missing items", `{"total":0}`, "{}", false},
		{"truncated", `{"items":[],"total":1}`, "{}", false},
		{"repeated page", fmt.Sprintf(`{"items":[{"id":%q,"domain":"example.org,*.example.org"}],"total":2}`, first), "{}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := testRequest(t)
			req.ExtendedConfigJSON = tc.config
			creates := 0
			servePingWAF(t, req, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /proxy/api/v1/certificates":
					fmt.Fprint(w, tc.list)
				case "POST /proxy/api/v1/certificates":
					creates++
					w.WriteHeader(http.StatusCreated)
					fmt.Fprintf(w, `{"id":%q}`, first)
				default:
					t.Error("unexpected write")
				}
			})
			res, err := new(deployer).Process(t.Context(), req, nil)
			if tc.create && (creates != 1 || res == nil || err != nil) || !tc.create && (creates != 0 || res != nil || err == nil) {
				t.Fatalf("creates %d, error %v", creates, err)
			}
		})
	}
}

func TestExplicitIDsFailureAndRetry(t *testing.T) {
	req := testRequest(t)
	req.ExtendedConfigJSON = fmt.Sprintf(`{"deployTarget":"certificate","certificateIds":" %s ; %s;%s"}`, first, second, first)
	var ids []string
	servePingWAF(t, req, func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/proxy/api/v1/certificates/")
		if r.Method != "PUT" {
			t.Error("explicit replacement may only use PUT")
		}
		ids = append(ids, id)
		if len(ids) == 2 {
			http.Error(w, "fixture-password fixture-token private-material", http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `{"id":%q}`, id)
	})
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	d := new(deployer)
	res, err := d.Process(t.Context(), req, logger)
	if res != nil || err == nil || !strings.Contains(err.Error(), second) || !strings.Contains(err.Error(), "403") {
		t.Fatal("failed replacement did not report the affected ID and HTTP status")
	}
	for _, secret := range []string{"fixture-password", "fixture-token", "private-material"} {
		if strings.Contains(err.Error()+logs.String(), secret) {
			t.Fatal("secret in error or log")
		}
	}
	if _, err := d.Process(t.Context(), req, logger); err != nil || !slices.Equal(ids, []string{first, second, first, second}) {
		t.Fatalf("retry wrote %v: %v", ids, err)
	}
}

func TestRejectInvalidOptionsBeforeLogin(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected login") }))
	defer server.Close()
	req := testRequest(t)
	req.AccessConfigJSON = fmt.Sprintf(`{"serverUrl":%q,"email":"me@example.org","password":"secret"}`, server.URL)
	for _, cfg := range []string{`{"deployTarget":"other"}`, `{"deployTarget":"certificate"}`, fmt.Sprintf(`{"deployTarget":"certificate","certificateIds":"%s;../system/tls"}`, first), `{"deployTarget":"certificate","certificateIds":";"}`, `{`} {
		req.ExtendedConfigJSON = cfg
		if _, err := new(deployer).Process(t.Context(), req, nil); err == nil {
			t.Errorf("accepted %s", cfg)
		}
	}
}

func TestCancellationDuringList(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req := testRequest(t)
	servePingWAF(t, req, func(w http.ResponseWriter, r *http.Request) {
		cancel()
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
			t.Error("request was not canceled")
		}
	})
	if _, err := new(deployer).Process(ctx, req, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}
