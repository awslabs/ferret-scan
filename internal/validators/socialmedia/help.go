// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package socialmedia

import "github.com/awslabs/ferret-scan/v2/internal/help"

// exampleConfig is the configuration block `ferret-scan --help SOCIAL_MEDIA` prints under
// CONFIGURATION, for the user to copy into a file. It is a raw string so the source reads exactly as
// the printed text: the values are double-quoted YAML, so every backslash of a pattern is written
// twice, and a single one is a parse error ("found unknown escape character"). TestHelpConfigBlock*
// in help_config_block_test.go takes the block from GetCheckInfo, loads it through the config loader
// and scans one profile URL per platform it lists (#1226).
//
// What the block deliberately leaves out, with the reason measured in #1226:
//   - A second pattern per platform for the URL without its protocol. Both patterns match a URL that
//     has one, and each match is reported, so that URL is reported twice (#1227).
//   - The bare @handle pattern under twitter. It also matches the @name inside youtube.com/@name and
//     tiktok.com/@name, so those URLs come back as one cluster that names twitter as well.
//   - positive_keywords, negative_keywords and platform_keywords. Each one replaces the built-in list
//     instead of adding to it, so a short example list lowers the defaults: "Template:" before a
//     GitHub URL moved it from MEDIUM 87 to HIGH 100.
const exampleConfig = `validators:
  social_media:
    # Required. One list of patterns per platform; a platform with no list is not detected.
    # Every pattern below matches a URL that starts with http:// or https://.
    platform_patterns:
      linkedin:
        - "(?i)https?://(?:www\\.)?linkedin\\.com/in/[a-zA-Z0-9_-]+"  # Profile URLs
        - "(?i)https?://(?:www\\.)?linkedin\\.com/company/[a-zA-Z0-9_-]+"  # Company pages
        - "(?i)https?://(?:www\\.)?linkedin\\.com/pub/[a-zA-Z0-9_/-]+"  # Public profiles
      twitter:
        - "(?i)https?://(?:www\\.)?(twitter|x)\\.com/[a-zA-Z0-9_]+"  # Profile URLs
        # A bare @handle needs a pattern of its own, such as "(?i)\\B@[a-zA-Z0-9_]{1,15}\\b".
        # It also matches the @name inside youtube.com/@name and tiktok.com/@name URLs.
      github:
        - "(?i)https?://(?:www\\.)?github\\.com/[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_.-]+)?"  # User/repo URLs
        - "(?i)https?://[a-zA-Z0-9_-]+\\.github\\.io"  # GitHub Pages
      facebook:
        # One pattern, so a numeric-ID URL is one match that includes the ID
        - "(?i)https?://(?:www\\.)?(facebook|fb)\\.com/(?:profile\\.php\\?id=\\d+|[a-zA-Z0-9._-]+)"
      instagram:
        - "(?i)https?://(?:www\\.)?instagram\\.com/[a-zA-Z0-9_.]+"  # Profile URLs
        - "(?i)https?://(?:www\\.)?instagr\\.am/[a-zA-Z0-9_.]+"  # Short URLs
      youtube:
        - "(?i)https?://(?:www\\.)?youtube\\.com/(?:user|c|channel)/[a-zA-Z0-9_-]+"  # Channel URLs
        - "(?i)https?://(?:www\\.)?youtube\\.com/@[a-zA-Z0-9_-]+"  # Handle format
      tiktok:
        - "(?i)https?://(?:www\\.)?tiktok\\.com/@[a-zA-Z0-9_.]+"  # Profile URLs
        - "(?i)https?://(?:www\\.)?tiktok\\.com/t/[a-zA-Z0-9]+"  # Short URLs
      discord:
        - "(?i)https?://(?:www\\.)?discord\\.gg/[a-zA-Z0-9]+"  # Server invites
        - "(?i)https?://(?:www\\.)?discord\\.com/users/\\d+"  # User references
      reddit:
        - "(?i)https?://(?:www\\.)?reddit\\.com/u(?:ser)?/[a-zA-Z0-9_-]+"  # User profiles
        - "(?i)https?://(?:www\\.)?reddit\\.com/r/[a-zA-Z0-9_]+"  # Subreddits

    # Allowlist patterns. A match overlapping one of these is EXCLUDED from the
    # report, not scored down. "whitelist_patterns" is a deprecated alias.
    allowlist_patterns:
      - "(?i)(?:twitter|x)\\.com/companybrand\\b"  # Name the whole handle: a word pattern also drops unrelated profiles
`

// GetCheckInfo returns standardized information about this check
func (v *Validator) GetCheckInfo() help.CheckInfo {
	// Create a new CheckInfo struct
	info := help.CheckInfo{}

	// Set basic information
	info.Name = "SOCIAL_MEDIA"
	info.ShortDescription = "Detects social media profiles, usernames, and handles across major platforms"
	info.DetailedDescription = `This validator detects social media references across major platforms including:
- LinkedIn profile URLs and handles (@username, linkedin.com/in/username)
- Twitter/X handles and profile URLs (@username, twitter.com/username, x.com/username)
- Facebook profile URLs and references (facebook.com/username, fb.com/username)
- GitHub usernames and repository URLs (github.com/username, github.io domains)
- Instagram handles and profile URLs (instagram.com/username, @username)
- YouTube channel URLs and handles (youtube.com/@username, youtube.com/c/channel)
- TikTok handles and profile URLs (tiktok.com/@username)
- Additional platforms (Discord, Reddit, Snapchat, etc.)

The validator uses configuration-driven pattern matching with platform-specific categorization
and contextual analysis to determine the likelihood that detected patterns represent actual
social media references. It includes false positive prevention to avoid flagging test data,
examples, and non-social-media content.

IMPORTANT: The validator ships no detection patterns. It reports nothing until a configuration lists
them under validators.social_media.platform_patterns; CONFIGURATION below has an example.`

	// Set patterns with detailed platform-specific descriptions
	info.Patterns = []string{
		"LinkedIn profile URLs (linkedin.com/in/username, linkedin.com/company/name, linkedin.com/pub/name)",
		"Twitter/X handles and URLs (@username with 1-15 characters, twitter.com/username, x.com/username)",
		"Facebook profile URLs (facebook.com/username, fb.com/username, facebook.com/profile.php?id=numeric)",
		"GitHub usernames and repositories (github.com/username, github.com/username/repo, username.github.io)",
		"Instagram handles and URLs (instagram.com/username, instagr.am/username, @username with 1-30 characters)",
		"YouTube channel URLs (youtube.com/@username, youtube.com/c/channel, youtube.com/user/username)",
		"TikTok handles and URLs (tiktok.com/@username, tiktok.com/t/shortcode)",
		"Discord server invites and user references (discord.gg/invite, discord.com/users/userid)",
		"Reddit user profiles and subreddits (reddit.com/u/username, reddit.com/r/subreddit)",
		"Additional platforms (Snapchat, Pinterest, Twitch, and other social media services)",
	}

	// Set supported formats with detailed validation rules
	info.SupportedFormats = []string{
		"LinkedIn: Profile URLs (/in/username), company pages (/company/name), public profiles (/pub/name) - 3-100 character usernames",
		"Twitter/X: Handles (@username with 1-15 alphanumeric/underscore chars), profile URLs (twitter.com, x.com), mobile variants",
		"Facebook: Profile URLs (facebook.com/username, fb.com/username), numeric IDs (profile.php?id=), page formats - 5-50 character usernames",
		"GitHub: Username URLs (github.com/username), repository URLs (github.com/user/repo), GitHub Pages (user.github.io) - 1-39 character usernames",
		"Instagram: Profile URLs (instagram.com/username, instagr.am/username), handle references (@username) - 1-30 character usernames with dots/underscores",
		"YouTube: Channel URLs (youtube.com/@username, /c/channel, /user/username), handle formats - alphanumeric with hyphens/underscores",
		"TikTok: Handle formats (tiktok.com/@username), short URLs (tiktok.com/t/code) - alphanumeric usernames with dots/underscores",
		"Discord: Server invites (discord.gg/invite), user references (discord.com/users/userid) - alphanumeric invite codes and numeric user IDs",
		"Reddit: User profiles (reddit.com/u/username), subreddit references (reddit.com/r/subreddit) - alphanumeric usernames with underscores/hyphens",
		"Additional platforms: Snapchat, Pinterest, Twitch with platform-specific username validation rules",
	}

	// Set confidence factors with detailed platform-specific information
	info.ConfidenceFactors = []help.ConfidenceFactor{
		{
			Name:        "Platform Pattern Validation",
			Description: "Validates URL format and username rules for specific platforms (LinkedIn: 3-100 chars, Twitter: 1-15 chars, GitHub: 1-39 chars, Instagram: 1-30 chars)",
			Weight:      35,
		},
		{
			Name:        "Contextual Keywords",
			Description: "Analyzes surrounding text for social media and platform-specific terminology (profile, social media, follow me, connect with me)",
			Weight:      25,
		},
		{
			Name:        "Platform-Specific Context",
			Description: "Checks for platform-specific keywords (LinkedIn: professional/career, Twitter: tweet/follow, GitHub: repository/code, Instagram: photo/story)",
			Weight:      15,
		},
		{
			Name:        "False Positive Prevention",
			Description: "Excludes test data, examples, placeholder content, and documentation patterns using negative keyword filtering",
			Weight:      15,
		},
		{
			Name:        "Profile Clustering",
			Description: "Boosts confidence for related social media profiles found together (same user across platforms, fragmented references)",
			Weight:      10,
		},
	}

	// Set keywords
	info.PositiveKeywords = v.positiveKeywords
	info.NegativeKeywords = v.negativeKeywords

	// Set configuration information. The block between the fences is exampleConfig, as it is.
	info.ConfigurationInfo = "Social media detection requires a configuration. The validator ships no patterns: with no\n" +
		"validators.social_media.platform_patterns it reports nothing and prints no warning, and the text\n" +
		"report says \"No matches found.\" Only --debug (or FERRET_DEBUG=1) says \"Social media detection disabled\".\n\n" +
		"Configuration file example (it loads with no warning and detects every platform it lists):\n" +
		"```\n" +
		exampleConfig +
		"```\n\n" +
		"Usage examples:\n" +
		"- Save the example as ferret.yaml and pass it: ferret-scan --config ferret.yaml --file document.txt\n" +
		"- See whether every value in a file takes effect, without scanning: ferret-scan --check-config --config ferret.yaml\n" +
		"- Use a profile the file defines (the example defines none): ferret-scan --config ferret.yaml --profile <name> --file document.txt\n" +
		"- Detect only some platforms by listing only their patterns under platform_patterns\n" +
		"- positive_keywords, negative_keywords and platform_keywords are optional. Each one replaces the built-in\n" +
		"  list instead of adding to it, so leave them out to keep the built-in lists\n\n" +
		"Platform-specific confidence factors:\n" +
		"- LinkedIn: High confidence for /in/, /company/, /pub/ URLs with valid usernames (3-100 chars)\n" +
		"- Twitter/X: High confidence for @handles (1-15 chars) and profile URLs\n" +
		"- GitHub: High confidence for user/repo URLs and .github.io domains (1-39 char usernames)\n" +
		"- Facebook: Medium-high confidence for profile URLs and numeric IDs (5-50 char usernames)\n" +
		"- Instagram: Medium-high confidence for profile URLs with valid usernames (1-30 chars)\n" +
		"- YouTube: Medium confidence for channel URLs and handle formats\n" +
		"- TikTok: Medium confidence for @handles and profile URLs\n" +
		"- Discord/Reddit: Medium confidence for server invites and user profiles\n\n" +
		"The validator automatically applies platform-specific validation rules and contextual analysis\n" +
		"to minimize false positives while maintaining high detection accuracy."

	// Set examples with comprehensive usage scenarios
	info.Examples = []string{
		"ferret-scan --file document.txt --checks SOCIAL_MEDIA",
		"ferret-scan --file document.txt --checks SOCIAL_MEDIA --confidence high",
		"ferret-scan --file resume.pdf --verbose --checks SOCIAL_MEDIA",
		"ferret-scan --file social-media-content.txt --checks SOCIAL_MEDIA --format json",
		"ferret-scan --config ferret.yaml --file document.txt --checks SOCIAL_MEDIA",
		"ferret-scan --config ferret.yaml --profile <name> --file document.txt",
		"ferret-scan --file documents/ --recursive --checks SOCIAL_MEDIA --debug",
		"ferret-scan --file presentation.pptx --checks SOCIAL_MEDIA --show-match",
		"ferret-scan --file marketing-materials/ --recursive --checks SOCIAL_MEDIA --format csv --output social-media-findings.csv",
		"ferret-scan --file employee-handbook.pdf --checks SOCIAL_MEDIA --confidence medium,high --verbose",
		"ferret-scan --file social-posts.txt --checks SOCIAL_MEDIA --enable-redaction --redaction-strategy simple",
		"ferret-scan --file company-docs/ --recursive --checks SOCIAL_MEDIA --suppression-file .social-media-suppressions.yaml",
	}

	return info
}
