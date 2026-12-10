// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package config

import "sort"

// ReservedCustomTypeNamesForTest exposes the two reserved-name copies to the external guard
// test in custom_types_reserved_test.go.
func ReservedCustomTypeNamesForTest() (detection, social []string) {
	for n := range reservedDetectionTypes {
		detection = append(detection, n)
	}
	for n := range reservedSocialDisplayNames {
		social = append(social, n)
	}
	sort.Strings(detection)
	sort.Strings(social)
	return detection, social
}
