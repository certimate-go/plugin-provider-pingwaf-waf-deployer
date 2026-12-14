package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
)

var certificateID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func parseIDs(raw string) ([]string, error) {
	var ids []string
	seen := make(map[string]bool)
	for part := range strings.SplitSeq(raw, ";") {
		id := strings.ToLower(strings.TrimSpace(part))
		if !certificateID.MatchString(id) {
			return nil, errors.New("certificateIds must contain one or more semicolon-separated UUIDs")
		}
		if !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	return ids, nil
}

func certificateDomain(chain string) (string, error) {
	block, _ := pem.Decode([]byte(chain))
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("invalid certificate PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || len(leaf.DNSNames) == 0 {
		return "", errors.New("PingWAF requires a certificate with DNS subject alternative names")
	}
	// PingWAF stores the complete DNS SAN list in order, lowercased and deduplicated.
	names := make([]string, 0, len(leaf.DNSNames))
	seen := make(map[string]bool)
	for _, name := range leaf.DNSNames {
		name = strings.ToLower(name)
		if name == "" || strings.ContainsAny(name, ", \t\r\n") {
			return "", errors.New("invalid DNS subject alternative name")
		}
		if !seen[name] {
			names = append(names, name)
			seen[name] = true
		}
	}
	return strings.Join(names, ","), nil
}

type certificateRecord struct {
	ID     string `json:"id"`
	Domain string `json:"domain"`
}

func (c *client) matchingIDs(ctx context.Context, domain string) ([]string, error) {
	var ids []string
	seen := make(map[string]bool)
	for page := 1; ; page++ {
		var list struct {
			Items []certificateRecord `json:"items"`
			Total *int                `json:"total"`
			Page  int                 `json:"page"`
		}
		path := fmt.Sprintf("/certificates?page=%d&page_size=200", page)
		if err := c.request(ctx, http.MethodGet, path, nil, &list); err != nil {
			return nil, fmt.Errorf("list PingWAF certificates on page %d: %w", page, err)
		}
		// An incomplete list must never trigger creation or a partial update.
		if list.Items == nil || list.Total == nil || (list.Page != 0 && list.Page != page) ||
			len(seen)+len(list.Items) > *list.Total || (len(list.Items) == 0 && len(seen) < *list.Total) {
			return nil, errors.New("inconsistent PingWAF certificate list")
		}
		for _, item := range list.Items {
			if !certificateID.MatchString(item.ID) || seen[item.ID] || item.Domain == "" {
				return nil, errors.New("invalid or repeated PingWAF certificate record")
			}
			seen[item.ID] = true
			if strings.EqualFold(item.Domain, domain) {
				ids = append(ids, item.ID)
			}
		}
		if len(seen) == *list.Total {
			return ids, nil
		}
	}
}

func deploy(ctx context.Context, access string, config deployConfig, cert certificate, logger *slog.Logger) error {
	var ids []string
	var domain string
	var err error
	switch config.Target {
	case "auto_match":
		domain, err = certificateDomain(cert.CertPEM)
	case "certificate":
		ids, err = parseIDs(config.CertificateIDs)
	default:
		return errors.New("deployTarget must be auto_match or certificate")
	}
	if err != nil {
		return err
	}
	c, err := login(ctx, access)
	if err != nil {
		return err
	}
	defer c.http.CloseIdleConnections()
	if config.Target == "auto_match" {
		ids, err = c.matchingIDs(ctx, domain)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			if !config.AutoCreate {
				return errors.New("no matching PingWAF certificate found and automatic creation is disabled")
			}
			var created certificateRecord
			if err := c.request(ctx, http.MethodPost, "/certificates", cert, &created); err != nil {
				return fmt.Errorf("create PingWAF certificate: %w", err)
			}
			if !certificateID.MatchString(created.ID) {
				return errors.New("PingWAF did not return the created certificate ID")
			}
			if logger != nil {
				logger.InfoContext(ctx, "Created unbound PingWAF certificate", "id", created.ID)
			}
			return nil
		}
	}

	for _, id := range ids {
		var updated certificateRecord
		if err := c.request(ctx, http.MethodPut, "/certificates/"+id, cert, &updated); err != nil {
			return fmt.Errorf("replace PingWAF certificate %s: %w", id, err)
		}
		if updated.ID != id {
			return fmt.Errorf("PingWAF did not confirm replacement of certificate %s", id)
		}
		if logger != nil {
			logger.InfoContext(ctx, "Replaced PingWAF certificate", "id", id)
		}
	}
	return nil
}
