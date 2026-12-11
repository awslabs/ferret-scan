// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"os"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/testisolation"
)

// TestMain keeps this package's tests off the developer's own files (#1205): the tests that pass
// config.LoadConfigOrDefault("") as the engine config read ~/.ferret-scan/config.yaml. For the whole
// run the home and config directories are fresh and empty, and a file left there fails the run
// (internal/testisolation).
//
// TestRedactionNeedsNoUserConfigDir runs this binary again as its own child, with a home it chose
// for that child and the rest of its own, already isolated, environment
// (redaction_config_dir_test.go). That child runs as it was started: isolating it again would
// replace the very home it tests.
func TestMain(m *testing.M) {
	if os.Getenv(configDirChildEnv) != "" {
		os.Exit(m.Run())
	}
	os.Exit(testisolation.Run(m))
}

// TestTheRunIsIsolatedFromTheDevelopersFiles pins the redirect: each variable names a directory made
// for this run.
func TestTheRunIsIsolatedFromTheDevelopersFiles(t *testing.T) {
	if err := testisolation.Check("HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA", "FERRET_CONFIG_DIR"); err != nil {
		t.Fatal(err)
	}
}
