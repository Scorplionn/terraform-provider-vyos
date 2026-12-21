// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

// Package provider is the Terraform and OpenTofu provider for VyOS.
//
// The provider configures one router through its HTTPS API. What it knows
// about the router's configuration tree comes from two places: the node
// catalog of the router's image, embedded in the provider or given by the
// user, and the configuration the router reports. A path is checked
// against the catalog before anything is sent, and a write is checked
// against what the router reports afterwards.
package provider

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
	"github.com/Scorplionn/terraform-provider-vyos/internal/converge"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyosapi"
)

// New returns the provider with the given version.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &vyosProvider{version: version} }
}

type vyosProvider struct {
	version string
}

type providerModel struct {
	URL                types.String `tfsdk:"url"`
	Key                types.String `tfsdk:"key"`
	CACertPEM          types.String `tfsdk:"ca_cert_pem"`
	CACertFile         types.String `tfsdk:"ca_cert_file"`
	TLSServerName      types.String `tfsdk:"tls_server_name"`
	InsecureSkipVerify types.Bool   `tfsdk:"insecure_skip_verify"`
	Save               types.Bool   `tfsdk:"save"`
	CatalogFile        types.String `tfsdk:"catalog_file"`
	CatalogMode        types.String `tfsdk:"catalog_mode"`
	// Timeouts is nil when the block is not given: a nested object that is
	// null has to go somewhere, and a struct is not somewhere.
	Timeouts *timeoutsModel `tfsdk:"timeouts"`
}

type timeoutsModel struct {
	Read  types.String `tfsdk:"read"`
	Write types.String `tfsdk:"write"`
}

func (p *vyosProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "vyos"
	resp.Version = p.version
}

func (p *vyosProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The [VyOS](https://vyos.io) provider configures one router through its HTTPS API. " +
			"Every argument may also be given as an environment variable of the same name in upper case: `VYOS_URL`, `VYOS_KEY` and so on.",
		Attributes: map[string]schema.Attribute{
			"url": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Where the router's API listens, such as `https://192.0.2.10`. It may be left out of the configuration and given as `VYOS_URL`. " +
					"The router's certificate is checked against the host of this address; see `tls_server_name`. " +
					"An `http://` address is accepted with a warning when it is not a loopback address: the API key then crosses the network unencrypted.",
			},
			"key": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				MarkdownDescription: "The API key, as configured under `service https api keys`. Terraform writes it to the state, hidden from output " +
					"but not from the file: keep the state as secret as the key. The `VYOS_KEY` environment variable spares the configuration file.",
			},
			"ca_cert_pem": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "The router's certificate, or that of the authority which signed it, in PEM form. " +
					"The router's certificate is verified against it instead of against the system's trusted certificates.",
			},
			"ca_cert_file": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "The same certificate, read from a file.",
			},
			"tls_server_name": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "The name the router's certificate must be made out to, when `url` carries something else. " +
					"A router without a certificate of its own serves a built-in self-signed one, made out to its host name: " +
					"when `url` carries the address, that host name goes here.",
			},
			"insecure_skip_verify": schema.BoolAttribute{
				Optional: true,
				MarkdownDescription: "Do not verify the router's certificate. Whoever answers is then taken for the router, " +
					"and so may read the API key. Off by default.",
			},
			"save": schema.BoolAttribute{
				Optional: true,
				MarkdownDescription: "Save the running configuration to the startup configuration after every successful write. " +
					"Off by default: a router that is rebooted goes back to its startup configuration, which is the way back from a change that locks it out.",
			},
			"catalog_file": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "A node catalog of the router's own image version, in the JSON form `tools/vyos-node-catalog.py` writes, optionally gzipped. " +
					"The provider carries the catalogs of VyOS 1.5.0 and 1.5.1; a file replaces the catalog of the same version.",
			},
			"catalog_mode": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "`auto` checks paths against the node catalog when there is one for the router's version and goes without it otherwise; " +
					"`off` always goes without. A warning says which one it was.",
			},
			"timeouts": schema.SingleNestedAttribute{
				Optional:            true,
				MarkdownDescription: "Limits on one request to the router.",
				Attributes: map[string]schema.Attribute{
					"read": schema.StringAttribute{
						Optional:            true,
						MarkdownDescription: "How long one read of the configuration may take, such as `30s`. Default `30s`.",
					},
					"write": schema.StringAttribute{
						Optional:            true,
						MarkdownDescription: "How long one write may take, the commit included, such as `5m`. Default `5m`.",
					},
				},
			},
		},
	}
}

// env returns what the configuration says, or else the environment
// variable, or else "".
func env(v types.String, name string) string {
	if !v.IsNull() {
		return v.ValueString()
	}
	return os.Getenv(name)
}

// envBool reads a boolean from the configuration, or else the environment
// variable, saying when the environment names something that is not one.
func envBool(v types.Bool, name string) (bool, error) {
	if !v.IsNull() {
		return v.ValueBool(), nil
	}
	switch strings.ToLower(os.Getenv(name)) {
	case "":
		return false, nil
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf("%s: %q is not a boolean: want 1, true, yes or on for yes, 0, false, no or off for no", name, os.Getenv(name))
}

// duration reads one limit from the configuration or the environment.
func duration(v types.String, attr path.Path, envName string, def time.Duration) (time.Duration, diag.Diagnostics) {
	var diags diag.Diagnostics
	s := env(v, envName)
	if s == "" {
		return def, diags
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		diags.AddAttributeError(attr, "Not a duration",
			fmt.Sprintf("%q is not a positive duration such as 30s or 5m.", s))
		return def, diags
	}
	return d, diags
}

func (p *vyosProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		func() resource.Resource { return &configTreeResource{} },
	}
}

func (p *vyosProvider) DataSources(context.Context) []func() datasource.DataSource {
	return nil
}

func (p *vyosProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	// Anything not known yet, as when a value comes from another
	// resource's attribute, is nothing to configure with: the provider
	// configures itself when apply makes them known. Checked on the raw
	// configuration, before it is taken apart: one unknown value spoils
	// the whole setup, from the address to a certificate to a timeout, and
	// a block that is unknown whole does not come apart at all.
	if !req.Config.Raw.IsFullyKnown() {
		tflog.Info(ctx, "the provider is not fully known yet: it will configure itself when it is")
		return
	}
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// The block left out is the defaults.
	var limits timeoutsModel
	if cfg.Timeouts != nil {
		limits = *cfg.Timeouts
	}
	read, diags := duration(limits.Read, path.Root("timeouts").AtName("read"), "VYOS_TIMEOUTS_READ", vyosapi.DefaultTimeout)
	resp.Diagnostics.Append(diags...)
	write, diags := duration(limits.Write, path.Root("timeouts").AtName("write"), "VYOS_TIMEOUTS_WRITE", vyosapi.DefaultConfigureTimeout)
	resp.Diagnostics.Append(diags...)

	url := env(cfg.URL, "VYOS_URL")
	if url == "" {
		resp.Diagnostics.AddAttributeError(path.Root("url"), "No router address",
			"Give the router's address in url or in the VYOS_URL environment variable.")
		return
	}

	key := env(cfg.Key, "VYOS_KEY")
	if key == "" {
		resp.Diagnostics.AddAttributeError(path.Root("key"), "No API key",
			"Give the router's API key in key or in the VYOS_KEY environment variable.")
		return
	}
	if resp.Diagnostics.HasError() {
		return
	}
	caCert, err := certificate(cfg)
	if err != nil {
		resp.Diagnostics.AddError("Cannot read the router's certificate", err.Error())
		return
	}

	opt := vyosapi.Options{
		APIKey:           key,
		CACert:           caCert,
		ServerName:       env(cfg.TLSServerName, "VYOS_TLS_SERVER_NAME"),
		Timeout:          read,
		ConfigureTimeout: write,
		UserAgent:        "terraform-provider-vyos/" + p.version,
	}
	opt.InsecureSkipVerify, err = envBool(cfg.InsecureSkipVerify, "VYOS_INSECURE_SKIP_VERIFY")
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("insecure_skip_verify"), "Not a boolean", err.Error())
		return
	}
	api, err := vyosapi.New(url, opt)
	if err != nil {
		resp.Diagnostics.AddError("Invalid router address", err.Error())
		return
	}

	// The one endpoint that needs no key tells a reachable router running
	// the API from anything else that answers at the address.
	info, err := api.Info(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Cannot reach the VyOS API", unreachable(err, opt))
		return
	}
	tflog.Info(ctx, "connected to the router", map[string]any{"version": info.Version, "hostname": info.Hostname})
	if api.Unencrypted() {
		resp.Diagnostics.AddWarning("The API key travels unencrypted",
			"The router's address says http://, so the API key and everything written to the router, secrets included, cross the network as they are. "+
				"Use the router's https address, or reach it through an SSH tunnel or a VPN.")
	}

	set, err := catalog.Embedded()
	if err != nil {
		resp.Diagnostics.AddError("The embedded node catalog is broken", err.Error())
		return
	}
	if file := env(cfg.CatalogFile, "VYOS_CATALOG_FILE"); file != "" {
		set, err = withCatalogFile(set, file)
		if err != nil {
			resp.Diagnostics.AddError("Cannot use catalog_file", err.Error())
			return
		}
	}

	r := newRouter(api, write)
	r.save, err = envBool(cfg.Save, "VYOS_SAVE")
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("save"), "Not a boolean", err.Error())
		return
	}
	switch mode := strings.ToLower(env(cfg.CatalogMode, "VYOS_CATALOG_MODE")); mode {
	case "", "auto":
		resp.Diagnostics.Append(r.useCatalog(ctx, set, info)...)
	case "off":
		tflog.Info(ctx, "node catalog switched off")
	default:
		resp.Diagnostics.AddAttributeError(path.Root("catalog_mode"), "Unknown catalog mode",
			fmt.Sprintf("%q is not auto or off.", mode))
		return
	}

	resp.ResourceData = r
	resp.DataSourceData = r
}

// useCatalog picks the catalog for the router. A catalog that does not
// belong to the router's version is still used, as a hint, and that is
// said in a warning: silently checking less would be the one thing the
// user could not find out.
func (r *router) useCatalog(ctx context.Context, set *catalog.Set, info vyosapi.Info) diag.Diagnostics {
	var diags diag.Diagnostics
	v, err := catalog.ParseVersion(info.Version)
	if err != nil {
		diags.AddWarning("No node catalog for this VyOS version",
			fmt.Sprintf("The router reports its version as %q, which is not a version the provider can read (%v). "+
				"Paths are sent as written and the kinds of nodes are read from the router. "+
				"A catalog taken from the router with tools/vyos-node-catalog.py and given in catalog_file turns the checks on.",
				info.Version, err))
		return diags
	}
	sel := set.Select(v)
	if sel.Catalog == nil {
		diags.AddWarning("No node catalog for this VyOS version",
			fmt.Sprintf("%s. Paths are sent as written and the kinds of nodes are read from the router. "+
				"A catalog taken from the router with tools/vyos-node-catalog.py and given in catalog_file turns the checks on.",
				sel.Reason))
		return diags
	}
	r.tree = sel.Catalog.Tree()
	r.kindOf = converge.TreeKindOf(r.tree)
	r.strict = sel.Mode == catalog.ModeStrict
	tflog.Info(ctx, "node catalog selected", map[string]any{
		"mode": sel.Mode.String(), "catalog": sel.Catalog.VyOSVersion, "reason": sel.Reason})
	if sel.Mode == catalog.ModeHint {
		diags.AddWarning("Node catalog of another VyOS version",
			fmt.Sprintf("%s. Paths are checked against it, and a path it does not know is a warning, not an error. "+
				"A catalog of the router's own version, taken with tools/vyos-node-catalog.py and given in catalog_file, makes the checks exact.",
				sel.Reason))
	}
	return diags
}

// certificate returns the PEM the router's certificate is verified
// against, or nil for the system's trusted certificates.
func certificate(cfg providerModel) ([]byte, error) {
	if pem := env(cfg.CACertPEM, "VYOS_CA_CERT_PEM"); pem != "" {
		return []byte(pem), nil
	}
	if file := env(cfg.CACertFile, "VYOS_CA_CERT_FILE"); file != "" {
		//nolint:gosec // The path is the user's argument: the file is theirs to name.
		pem, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("ca_cert_file: %w", err)
		}
		return pem, nil
	}
	return nil, nil
}

// unreachable names the common causes behind a failure to reach the API.
func unreachable(err error, opt vyosapi.Options) string {
	text := err.Error()
	var apiErr *vyosapi.Error
	if errors.As(err, &apiErr) && apiErr.StatusCode == 0 && strings.Contains(text, "certificate") && !opt.InsecureSkipVerify {
		return text + "\n\nThe router's certificate is not trusted. Give the router's certificate, or that of the authority " +
			"which signed it, in ca_cert_pem or ca_cert_file. If the certificate is made out to a name and url carries an " +
			"address, or the other way round, set tls_server_name. insecure_skip_verify turns the check off, and whoever " +
			"answers is then taken for the router."
	}
	return text
}

// withCatalogFile adds the user's catalog, replacing the embedded one of
// the same version.
func withCatalogFile(set *catalog.Set, file string) (*catalog.Set, error) {
	//nolint:gosec // The path is the user's argument: the file is theirs to name.
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	var own *catalog.Catalog
	if strings.HasSuffix(strings.ToLower(file), ".gz") {
		own, err = catalog.ParseGZIP(bytes.NewReader(raw))
	} else {
		own, err = catalog.Parse(bytes.NewReader(raw))
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	var cs []*catalog.Catalog
	for _, c := range set.Catalogs() {
		if c.VyOSVersion != own.VyOSVersion {
			cs = append(cs, c)
		}
	}
	return catalog.NewSet(append(cs, own)...)
}
