// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build !race

package scorecorpus

// raceEnabled reports whether the test binary was built with the race detector. The
// race detector adds a large and variable wall-clock cost, so
// TestCorpusRunsInReasonableTime logs its per-layer cost under -race and asserts its
// budget only without it (#1234). The layers still run under -race.
const raceEnabled = false
