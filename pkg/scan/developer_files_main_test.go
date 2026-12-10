// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"os"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/testisolation"
)

// TestMain keeps this package's tests off the developer's own files (#1205): an entry point called
// with neither ConfigPath nor DisableConfigDiscovery runs config.LoadConfigOrDefault(""), which read
// ~/.ferret-scan/config.yaml. For the whole run the home and config directories are fresh and empty,
// and a file left there fails the run (internal/testisolation).
func TestMain(m *testing.M) {
	os.Exit(testisolation.Run(m))
}

// TestTheRunIsIsolatedFromTheDevelopersFiles pins the redirect: each variable names a directory made
// for this run.
func TestTheRunIsIsolatedFromTheDevelopersFiles(t *testing.T) {
	if err := testisolation.Check("HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA", "FERRET_CONFIG_DIR"); err != nil {
		t.Fatal(err)
	}
}
