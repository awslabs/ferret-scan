// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package precommithook holds the test that keeps the published pre-commit hook
// (.pre-commit-hooks.yaml) and the hook examples in the documents in step with what the
// scanner reads: every staged text file is handed to the hook, whatever its name, and every
// file kind the router reads by extension has a recorded decision for the hook (#1256).
//
// The package has no code of its own; the test is in hook_files_test.go.
package precommithook
