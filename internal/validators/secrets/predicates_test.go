// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import "strings"

// Test-only predicates (#1089). The scan path reads providerTypeOf and the per-line caches directly;
// these wrappers stay because validator_test.go and aws_temporary_key_test.go pin them.

// isAWSAccessKey checks if the match is an AWS access key: the table's
// AWS_ACCESS_KEY row, an exact 20-byte window. Before #769 this was a prefix
// and a length with no character-class check; the table adds the class, so a
// 20-byte token with a lowercase letter after AKIA is generic, not AWS.
func (v *Validator) isAWSAccessKey(match string) bool {
	typ, _ := providerTypeOf(match)
	return typ == "AWS_ACCESS_KEY"
}

// isGitHubToken checks if the match is a GitHub token
func (v *Validator) isGitHubToken(match string) bool {
	typ, _ := providerTypeOf(match)
	return typ == "GITHUB_TOKEN"
}

// isGoogleCloudAPIKey checks if the match is a Google Cloud API key
func (v *Validator) isGoogleCloudAPIKey(match string) bool {
	typ, _ := providerTypeOf(match)
	return typ == "GOOGLE_CLOUD_API_KEY"
}

// isStripeAPIKey checks if the match is a Stripe API key
func (v *Validator) isStripeAPIKey(match string) bool {
	typ, _ := providerTypeOf(match)
	return typ == "STRIPE_API_KEY"
}

// isGitLabToken checks if the match is a GitLab personal access token
func (v *Validator) isGitLabToken(match string) bool {
	typ, _ := providerTypeOf(match)
	return typ == "GITLAB_TOKEN"
}

// isDockerToken checks if the match is a Docker Hub personal access token
func (v *Validator) isDockerToken(match string) bool {
	typ, _ := providerTypeOf(match)
	return typ == "DOCKER_TOKEN"
}

// isSlackToken checks if the match is a Slack token. It validates the full token
// structure rather than just the prefix: the previous prefix-only check returned
// true for any string starting with the bot/user token prefix and scored it 94.
func (v *Validator) isSlackToken(match string) bool {
	typ, _ := providerTypeOf(match)
	return typ == "SLACK_TOKEN"
}

// isTabularData checks if the secret appears to be in a tabular format
func (v *Validator) isTabularData(line, match string) bool {
	// Check for common tabular delimiters
	tabCount := strings.Count(line, "\t")
	commaCount := strings.Count(line, ",")
	semicolonCount := strings.Count(line, ";")
	pipeCount := strings.Count(line, "|")

	// If line has common delimiters, likely tabular
	if tabCount > 0 || commaCount >= 2 || semicolonCount >= 2 || pipeCount >= 2 {
		return true
	}

	// Check for multiple consecutive spaces (common in fixed-width tabular data)
	if len(v.multiSpacePattern.FindAllString(line, -1)) >= 2 {
		return true
	}

	// Check for common configuration patterns (keys followed by secrets)
	return v.configPattern.MatchString(line)
}
