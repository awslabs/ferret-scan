// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import "fmt"

// --file is repeatable: every value is scanned (#1167). main's *inputFile keeps the first value for
// the code that only asks whether --file was given or is "-"; inputFiles carries them all.

// appendInputFile is the Set function --file is registered with. Each value is appended to all, so
// `--file a --file b` scans both, as `a b` does; flag.String kept only the last and said nothing (#1167).
// first receives the first non-empty value. "-" reads stdin, which cannot be mixed with other inputs,
// so the combination is refused here rather than dropping one side.
func appendInputFile(first *string, all *[]string) func(string) error {
	return func(v string) error {
		if v == "" {
			return nil
		}
		for _, prev := range *all {
			if v == "-" || prev == "-" {
				return fmt.Errorf("--file - (stdin) cannot be combined with other --file values")
			}
		}
		if *first == "" {
			*first = v
		}
		*all = append(*all, v)
		return nil
	}
}
