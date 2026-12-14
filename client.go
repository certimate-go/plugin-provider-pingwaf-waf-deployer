package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type accessConfig struct {
	ServerURL                string `json:"serverUrl"`
	Email                    string `json:"email"`
	Password                 string `json:"password"`
	AllowInsecureConnections bool   `json:"allowInsecureConnections"`
}

type certificate struct {
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

type client struct {
	http    *http.Client
	baseURL string
	token   string
}

func login(ctx context.Context, raw string) (*client, error) {
	var access accessConfig
	if json.Unmarshal([]byte(raw), &access) != nil {
		return nil, errors.New("invalid PingWAF access configuration")
	}
	base, err := url.Parse(strings.TrimSpace(access.ServerURL))
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Hostname() == "" ||
		base.User != nil || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" {
		return nil, errors.New("serverUrl must be an HTTP(S) URL without credentials, query or fragment")
	}
	access.Email = strings.TrimSpace(access.Email)
	if access.Email == "" || access.Password == "" {
		return nil, errors.New("PingWAF email and password are required")
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: access.AllowInsecureConnections}
	c := &client{
		baseURL: strings.TrimRight(base.String(), "/") + "/api/v1",
		http: &http.Client{
			Transport: transport,
			Timeout:   45 * time.Second,
			// A redirect must never forward a password or private key to another endpoint.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	if err := c.authenticate(ctx, access); err != nil {
		c.http.CloseIdleConnections()
		return nil, fmt.Errorf("log in to PingWAF: %w", err)
	}
	return c, nil
}

func (c *client) authenticate(ctx context.Context, access accessConfig) error {
	var result struct {
		AccessToken string `json:"access_token"`
		User        struct {
			MustChangePassword bool `json:"must_change_password"`
		} `json:"user"`
	}
	credentials := map[string]string{"email": access.Email, "password": access.Password}
	if err := c.request(ctx, http.MethodPost, "/auth/login", credentials, &result); err != nil {
		return err
	}
	if result.User.MustChangePassword {
		return errors.New("change the initial password in the PingWAF console before deploying")
	}
	if strings.TrimSpace(result.AccessToken) == "" {
		return errors.New("PingWAF login returned no access token")
	}
	c.token = result.AccessToken
	return nil
}

func (c *client) request(ctx context.Context, method, path string, payload, result any) error {
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return errors.New("cannot encode PingWAF request")
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return errors.New("invalid PingWAF request URL")
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return context.DeadlineExceeded
		}
		var verifyErr *tls.CertificateVerificationError
		if errors.As(err, &verifyErr) {
			return errors.New("PingWAF TLS certificate verification failed")
		}
		return errors.New("cannot connect to the PingWAF API")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		if delay, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && delay > 0 {
			return fmt.Errorf("PingWAF rate limit reached (HTTP 429), retry in %d seconds", delay)
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("PingWAF returned HTTP %d", resp.StatusCode)
	}
	const limit = 8 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || len(data) > limit || json.Unmarshal(data, result) != nil {
		return errors.New("invalid PingWAF JSON response")
	}
	return nil
}
