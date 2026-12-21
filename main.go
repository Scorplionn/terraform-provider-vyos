// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

// Package main is the entry point of the Terraform provider for VyOS.
//
// The provider talks to the VyOS HTTPS API only; it never opens SSH or any
// other channel to the router.
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/Scorplionn/terraform-provider-vyos/internal/provider"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	var debug bool

	flag.BoolVar(&debug, "debug", false, "run the provider with support for debuggers such as delve")
	flag.Parse()

	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.opentofu.org/Scorplionn/vyos",
		Debug:   debug,
	})
	if err != nil {
		log.Fatal(err.Error())
	}
}
