package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"

	"github.com/certimate-go/certimate/pkg/plugin"
	githubplugin "github.com/hashicorp/go-plugin"
)

type deployer struct{ plugin.NoopFinalizer }

//go:embed schema
var schemas embed.FS

func main() {
	githubplugin.Serve(plugin.ServeConfig(&deployer{}))
}

func (*deployer) GetMetadata(context.Context) (*plugin.Metadata, error) {
	return &plugin.Metadata{
		ProviderType: "pingwaf-waf", AccessProviderType: "pingwaf",
		ProtocolVersion: plugin.ProtocolVersion, Capability: plugin.CapabilityDeploy,
		Category: "firewall", DisplayNameKey: "plugin.pingwaf-waf.name", AccessDisplayNameKey: "plugin.pingwaf.name",
	}, nil
}

func (*deployer) GetConfigSchema(context.Context) (*plugin.ConfigSchema, error) {
	access, err := plugin.LoadAccessSchema(schemas)
	if err != nil {
		return nil, err
	}
	config, err := plugin.LoadProviderSchema(schemas)
	if err != nil {
		return nil, err
	}
	i18n, err := plugin.LoadI18n(schemas)
	if err != nil {
		return nil, err
	}
	return &plugin.ConfigSchema{AccessSchemaJSON: access, ProviderSchemaJSON: config, I18n: i18n}, nil
}

type deployConfig struct {
	Target         string `json:"deployTarget"`
	AutoCreate     bool   `json:"autoCreateWhenNotMatch"`
	CertificateIDs string `json:"certificateIds"`
}

func (*deployer) Process(ctx context.Context, req *plugin.Request, logger *slog.Logger) (*plugin.Result, error) {
	if req == nil || req.Deploy == nil || strings.TrimSpace(req.Deploy.CertificatePEM) == "" || strings.TrimSpace(req.Deploy.PrivateKeyPEM) == "" {
		return nil, errors.New("certificate and private key are required")
	}
	config := deployConfig{Target: "auto_match", AutoCreate: true}
	if raw := strings.TrimSpace(req.ExtendedConfigJSON); raw != "" {
		if err := json.Unmarshal([]byte(raw), &config); err != nil {
			return nil, errors.New("invalid PingWAF deployment configuration")
		}
	}
	cert := certificate{CertPEM: req.Deploy.CertificatePEM, KeyPEM: req.Deploy.PrivateKeyPEM}
	if err := deploy(ctx, req.AccessConfigJSON, config, cert, logger); err != nil {
		return nil, err
	}
	return &plugin.Result{Deploy: &plugin.DeployResult{}}, nil
}
