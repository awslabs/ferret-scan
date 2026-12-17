// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package socialmedia

import (
	stdctx "context"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/awslabs/ferret-scan/v2/internal/config"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/execguard"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
	"github.com/awslabs/ferret-scan/v2/internal/validators/kwmatch"
)

// Compiled once at package init rather than per call.
//
// Two shapes were doing this per MATCH, in functions reached once for every finding:
//
//   - 43 inline regexp.MustCompile calls over just 16 distinct literal patterns, inside the
//     per-platform username validators
//   - 5 uses of the package-level regexp.MatchString(pattern, s), which COMPILES ITS PATTERN ON
//     EVERY CALL -- a detail easy to miss because the call reads like a simple predicate
//
// Measured on a 126KB input producing 6,400 matches: 207.8 MB allocated, ~34 KB per match, roughly
// 1,730x the size of the input, and 2.38 MILLION allocations for a single ValidateContent. In the
// profile, regexp.compile accounted for 522 MB of 861 MB (60%), and after the MustCompile hoist the
// remaining 333 MB of 667 MB was all reached through regexp.MatchString.
//
// This is a cost a user pays on any file dense with profile URLs. It also nearly broke CI: under the
// race detector the same allocation amplifies ~22x, which is how the complexity guard reached 14.4 GB
// and got ubuntu-latest OOM-killed.
//
// MustCompile at package scope is right for these: every pattern is a literal, so a failure is a
// programming error that should panic at startup rather than be discarded per call. The one genuinely
// DYNAMIC pattern in this file (an email domain built with regexp.QuoteMeta) is left alone -- it
// cannot be hoisted, and it sits behind an early return that a URL match never passes.
var (
	reNotAlnumDash              = regexp.MustCompile(`[^a-zA-Z0-9-]`)
	reNotAlnumDotUnderscoreDash = regexp.MustCompile(`[^a-zA-Z0-9._-]`)
	reNotAlnumUnderscore        = regexp.MustCompile(`[^a-zA-Z0-9_]`)
	reYouTubeChannelID          = regexp.MustCompile(`^UC[a-zA-Z0-9_-]{22}$`)
	reAlnumDash                 = regexp.MustCompile(`^[a-zA-Z0-9-]+$`)
	reAlnumDotUnderscoreDash    = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	reAlnumDotUnderscore        = regexp.MustCompile(`^[a-zA-Z0-9._]+$`)
	reAlnumInnerDash            = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$`)
	reAlnum                     = regexp.MustCompile(`^[a-zA-Z0-9]+$`)
	reAlnumUnderscoreDash       = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	reAlnumUnderscoreDot        = regexp.MustCompile(`^[a-zA-Z0-9_.]+$`)
	reAlnumUnderscoreSlashDash  = regexp.MustCompile(`^[a-zA-Z0-9_/-]+$`)
	reAlnumUnderscore           = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)
	reAllDigits                 = regexp.MustCompile(`^\d+$`)
	reLeadingDigit              = regexp.MustCompile(`^\d`)
	reFacebookProfileID         = regexp.MustCompile(`profile\.php\?id=(\d+)`)
	reDigitsOnly                = regexp.MustCompile(`^[0-9]+$`)
	reSingleLetter              = regexp.MustCompile(`^[a-zA-Z]$`)
	reOnlyUnderscoreDot         = regexp.MustCompile(`^[_.]+$`)
	reNoAlnum                   = regexp.MustCompile(`^[^a-zA-Z0-9]+$`)

	// isPlaceholderURL's patterns, compiled once. They are literals, so there is nothing to cache.
	placeholderRegexps = []*regexp.Regexp{
		regexp.MustCompile(`\[.*\]`), regexp.MustCompile(`\{.*\}`), regexp.MustCompile(`<.*>`),
		regexp.MustCompile(`\$\{.*\}`), regexp.MustCompile(`\{\{.*\}\}`),
	}
)

// contextWindowBounds returns a [lo, hi) byte window of width up to maxWidth
// centered on a match (at matchOffset, matchLen long) within a string of
// lineLen bytes. Used only when a line exceeds the context cap, so that
// per-match keyword scanning stays bounded near the match instead of rescanning
// a hostile multi-hundred-KB line. The window is clamped to [0, lineLen].
func contextWindowBounds(lineLen, matchOffset, matchLen, maxWidth int) (int, int) {
	if lineLen <= maxWidth {
		return 0, lineLen
	}
	if matchOffset < 0 {
		matchOffset = 0
	}
	// Center the window on the match, with the remaining budget split as margin.
	margin := (maxWidth - matchLen) / 2
	if margin < 0 {
		margin = 0
	}
	lo := matchOffset - margin
	if lo < 0 {
		lo = 0
	}
	hi := lo + maxWidth
	if hi > lineLen {
		hi = lineLen
		lo = hi - maxWidth
		if lo < 0 {
			lo = 0
		}
	}
	return lo, hi
}

// Validator implements the detector.Validator interface for detecting
// social media profiles, usernames, and handles across major platforms.
// Detection is configuration-driven and supports platform-specific patterns.
type Validator struct {
	// Platform-specific pattern groups
	platformPatterns map[string][]string
	compiledPatterns map[string][]*regexp.Regexp

	// sortedPlatforms holds the compiledPatterns keys in sorted order so identifyPlatform
	// can iterate deterministically without sorting per match. Rebuilt by
	// rebuildSortedPlatforms wherever compiledPatterns is finalised — read-only on the
	// scanning path, which is what keeps it race-free.
	sortedPlatforms []string

	// Contextual analysis keywords
	positiveKeywords []string
	negativeKeywords []string

	// Platform-specific keywords for enhanced context
	platformKeywords map[string][]string

	// False positive prevention
	allowlistPatterns         []string
	compiledAllowlistPatterns []*regexp.Regexp

	// Configuration tracking
	patternsConfigured bool

	// configWarnings are the configured values Configure could not use; see ConfigWarnings.
	configWarnings []config.ValueWarning
	// warnScope prefixes the path of a warning recorded by the current Configure call; see Config.ValuePathScope.
	warnScope string

	// Social media profile clustering configuration
	clusteringConfig SocialMediaClusteringConfig

	// Observability
	observer observability.Observer
}

// SocialMediaClusteringAnalysis contains the results of analyzing whether multiple social media matches
// form a coherent profile cluster that should be reconstructed into a single finding
type SocialMediaClusteringAnalysis struct {
	// IsProfileCluster indicates if the patterns appear to form a coherent profile cluster
	IsProfileCluster bool

	// ClusterType classifies the type of profile cluster detected
	ClusterType string // "same_user_multi_platform", "related_profiles", "fragmented_references", "mixed_cluster"

	// Confidence represents how confident we are that this is a profile cluster (0.0 to 1.0)
	Confidence float64

	// ProximityScore measures how close the patterns are to each other (0.0 to 1.0)
	ProximityScore float64

	// PlatformGrouping lists the platforms that were found together
	PlatformGrouping []string

	// ShouldReconstruct indicates the final decision on whether to reconstruct
	ShouldReconstruct bool

	// ReconstructionReason explains why the decision was made
	ReconstructionReason string

	// UserIdentifiers contains extracted usernames/identifiers that suggest same user
	UserIdentifiers []string

	// ClusteringFactors contains factors that contributed to clustering decision
	ClusteringFactors map[string]float64
}

// SocialMediaClusteringConfig contains configuration for social media profile clustering behavior
type SocialMediaClusteringConfig struct {
	// Enabled controls whether profile clustering is active
	Enabled bool

	// ProximityThreshold is the maximum character distance for patterns to be considered related
	ProximityThreshold int

	// ConfidenceBoosts define confidence increases for different clustering scenarios
	ConfidenceBoosts map[string]float64

	// MaxConfidence caps the maximum confidence for reconstructed profile clusters
	MaxConfidence float64

	// MinConfidenceThreshold filters out findings below this confidence level
	MinConfidenceThreshold float64

	// SameUserIndicators defines patterns that suggest the same user across platforms
	SameUserIndicators []string
}

// Performance bounds to prevent pathological / hostile inputs from triggering
// quadratic behavior. These do not affect detection on normal input: real
// source lines and documents are far smaller than these caps.
const (
	// maxContextLineLen bounds how much of a single line is scanned for keyword
	// context per match. Without a cap, a single multi-hundred-KB line packed
	// with matches makes per-match context analysis O(matches × lineLen) (i.e.
	// O(n^2)). Keyword context only needs the text near the match. Real source,
	// config, and prose lines sit well under 2 KB, so this cap leaves normal
	// lines fully analyzed (identical behavior) while bounding the hostile case
	// where one absurdly long line holds thousands of matches.
	maxContextLineLen = 2048

	// maxClusterMatches caps how many matches are fed into the O(M^2) clustering
	// stage. Beyond this, matches are returned individually (clustering is a
	// best-effort enrichment, never the reason a finding is or isn't reported).
	// Real documents carry a handful of social profiles; reaching four digits of
	// matches means the input is degenerate, where clustering them adds no value
	// and only burns CPU. Kept comfortably above any realistic document so
	// legitimate clustering behavior is unchanged.
	maxClusterMatches = 1000

	// clusterProximityLineWindow bounds the clustering neighbor search. Match
	// distance is computed purely from line numbers (|Δline| × 80 chars), and
	// the default proximity threshold is 500 chars, so only matches within
	// ceil(500/80)=7 lines can ever cluster. Matches are grouped by line so the
	// neighbor search stays local instead of comparing all M×M pairs. A margin
	// is added so a future threshold bump degrades gracefully.
	clusterProximityLineWindow = 16
)

// Internal configuration constants for social media profile clustering
// These are sensible defaults based on real-world social media patterns
const (
	// Default proximity threshold for social media clustering (characters)
	DefaultSocialMediaProximityThreshold = 500

	// Default confidence boosts for different clustering scenarios
	DefaultSameUserBoost        = 25.0
	DefaultRelatedProfilesBoost = 15.0
	DefaultFragmentedRefsBoost  = 10.0
	DefaultMultiPlatformBoost   = 20.0

	// Default confidence bounds
	DefaultSocialMediaMaxConfidence          = 95.0
	DefaultSocialMediaMinConfidenceThreshold = 30.0
)

// NewValidator creates and returns a new Validator instance
// with default patterns and keywords for detecting social media references.
func NewValidator() *Validator {
	v := &Validator{
		// Initialize platform patterns as empty - will be configured later
		platformPatterns: make(map[string][]string),
		compiledPatterns: make(map[string][]*regexp.Regexp),

		// Default positive keywords that suggest social media context
		positiveKeywords: []string{
			"profile", "social media", "follow me", "connect with me", "find me on",
			"social", "handle", "username", "account", "page", "channel",
			"follow", "connect", "link", "contact", "reach me", "social network",
		},

		// Default negative keywords that suggest this is not social media
		negativeKeywords: []string{
			"example", "test", "placeholder", "demo", "sample", "template",
			"mock", "fake", "dummy", "tutorial", "documentation", "guide",
			"not real", "fictional", "made up", "for testing",
		},

		// Platform-specific keywords for enhanced context analysis
		platformKeywords: map[string][]string{
			"linkedin": {
				"professional", "career", "network", "business", "work",
				"employment", "job", "resume", "cv", "experience",
			},
			"twitter": {
				"tweet", "follow", "retweet", "hashtag", "mention",
				"timeline", "trending", "viral", "thread",
			},
			"github": {
				"repository", "code", "project", "commit", "pull request",
				"fork", "star", "issue", "developer", "programming",
			},
			"facebook": {
				"post", "share", "like", "comment", "friend",
				"page", "group", "event", "photo", "status",
			},
			"instagram": {
				"photo", "image", "story", "reel", "hashtag",
				"filter", "post", "share", "follow", "like",
			},
			"youtube": {
				"video", "channel", "subscribe", "playlist", "watch",
				"upload", "stream", "content", "creator", "vlog",
			},
			"tiktok": {
				"video", "viral", "trend", "dance", "challenge",
				"creator", "content", "short", "clip", "sound",
			},
			"threads": {
				"post", "follow", "thread", "reply", "repost",
			},
			"bluesky": {
				"post", "follow", "skeet", "repost", "feed",
			},
			"mastodon": {
				"toot", "boost", "follow", "instance", "fediverse", "federated",
			},
		},

		// Initialize false positive prevention
		allowlistPatterns:         []string{},
		compiledAllowlistPatterns: []*regexp.Regexp{},

		// Track configuration status
		patternsConfigured: false,

		// Initialize clustering configuration with defaults
		clusteringConfig: SocialMediaClusteringConfig{
			Enabled:            true, // Enable clustering by default
			ProximityThreshold: DefaultSocialMediaProximityThreshold,
			ConfidenceBoosts: map[string]float64{
				"same_user_multi_platform": DefaultSameUserBoost,
				"related_profiles":         DefaultRelatedProfilesBoost,
				"fragmented_references":    DefaultFragmentedRefsBoost,
				"multi_platform_presence":  DefaultMultiPlatformBoost,
			},
			MaxConfidence:          DefaultSocialMediaMaxConfidence,
			MinConfidenceThreshold: DefaultSocialMediaMinConfidenceThreshold,
			SameUserIndicators: []string{
				"same_username", "similar_username", "name_match", "bio_match",
				"cross_reference", "linked_profiles", "consistent_branding",
			},
		},
	}

	return v
}

// SetObserver sets the observability component
func (v *Validator) SetObserver(observer observability.Observer) {
	v.observer = observer
}

// Configure configures the validator with custom settings from the configuration.
//
// A value it cannot use is dropped, as it always was, and is now also recorded for ConfigWarnings
// (#903): a scalar where a list or map belongs, a non-string entry, a pattern RE2 rejects. Before, a
// partly invalid pattern list reached only the debug channels, an all-invalid platform_patterns wrote a
// generic warning straight to os.Stderr, and a scalar or non-string entry had no message at all.
// Configure writes nothing to os.Stderr now; its details go to the debug observer when one is attached.
// An absent key, or one present with no value, configures nothing and is not a defect.
func (v *Validator) Configure(cfg *config.Config) {
	v.warnScope = cfg.ValueScope() // labels a profile pass's warnings (#903)
	// Enhanced error handling for configuration loading failures
	defer func() {
		if r := recover(); r != nil {
			// Log panic recovery
			if v.observer != nil && v.observer.Debug() != nil {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Configuration panic: %v", r))
			}
			// Ensure validator is in a safe state after panic
			v.patternsConfigured = false
			v.platformPatterns = make(map[string][]string)
			v.compiledPatterns = make(map[string][]*regexp.Regexp)
			v.rebuildSortedPlatforms()
		}
	}()

	// Check if we have validator-specific configuration
	if cfg == nil {
		// No configuration available - log that no patterns are configured
		v.logConfigurationError("configuration object is nil", "no configuration available")
		return
	}

	if cfg.Validators == nil {
		// No validators configuration section - log that no patterns are configured
		v.logConfigurationError("validators configuration section is nil", "no validators configuration section")
		return
	}

	// Get social media validator config if it exists
	smConfig, ok := cfg.Validators["social_media"]
	if !ok {
		// No social media configuration section - log that no patterns are configured
		v.logNoSocialMediaPatterns("no social_media configuration section")
		return
	}

	patternsPath := config.ValidatorKeyPath("social_media", "platform_patterns")

	// Update platform patterns if provided
	if patterns, ok := smConfig["platform_patterns"].(map[string]any); ok {
		// Set configuration flag to true when platform_patterns section is present
		v.patternsConfigured = true

		// Handle empty platform_patterns map - log informational message
		if len(patterns) == 0 {
			v.platformPatterns = make(map[string][]string)
			v.logNoSocialMediaPatterns("empty platform_patterns map configured")
			v.compilePlatformPatterns()
			return
		}

		validPlatforms := make(map[string][]string)
		totalPatterns := 0
		totalInvalid := 0
		// Values that cannot be used, recorded after the loop: only then is it known which
		// platforms kept a pattern, which decides what dropping each one cost.
		var rejected []rejectedPattern

		// Process each platform's patterns, in name order so the warnings read the same on every
		// run (each platform's patterns are kept independently, so the order changes nothing else)
		platforms := make([]string, 0, len(patterns))
		for platform := range patterns {
			platforms = append(platforms, platform)
		}
		sort.Strings(platforms)
		for _, platform := range platforms {
			platformPath := patternsPath + "." + platform
			platformPatternsList, ok := patterns[platform].([]any)
			if !ok {
				// `github:` with no value loads nothing, like an absent platform. A scalar
				// (`github: 'github\.com/…'`) was measured dropping every github finding silently.
				if raw := patterns[platform]; raw != nil {
					rejected = append(rejected, rejectedPattern{
						rejectedValue: rejectedValue{path: platformPath, problem: config.WrongType("a list of patterns", raw)},
						platform:      platform,
						whole:         true,
					})
				}
				continue
			}
			validPatterns := []string{}
			invalidCount := 0

			// Validate each pattern for this platform
			for i, patternAny := range platformPatternsList {
				path := config.ElementPath(platformPath, i)
				patternStr, ok := patternAny.(string)
				if !ok {
					rejected = append(rejected, rejectedPattern{
						rejectedValue: rejectedValue{path: path, problem: config.WrongType("a pattern string", patternAny)},
						platform:      platform,
					})
					continue
				}
				// Add case-insensitive flag if not already present
				processedPattern := v.ensureCaseInsensitive(patternStr)

				// Validate regex pattern using regexp.Compile(). The string checked is the one
				// that is compiled for the scan, (?i) included.
				if _, err := regexp.Compile(processedPattern); err != nil {
					// Log warning for invalid pattern but continue with valid ones
					if v.observer != nil && v.observer.Debug() != nil {
						v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Invalid %s pattern '%s': %v", platform, patternStr, err))
						v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Skipping invalid regex pattern for %s: '%s' - Error: %v", platform, patternStr, err))
					}
					rejected = append(rejected, rejectedPattern{
						rejectedValue: rejectedValue{path: path, problem: config.InvalidRegex(err)},
						platform:      platform,
					})
					invalidCount++
					totalInvalid++
					continue
				}
				validPatterns = append(validPatterns, processedPattern)
				totalPatterns++
			}

			// Store only valid patterns for this platform
			if len(validPatterns) > 0 {
				validPlatforms[platform] = validPatterns
			}

			// Log platform-specific pattern validation results
			if v.observer != nil && v.observer.Debug() != nil {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Platform %s pattern validation: %d valid, %d invalid patterns", platform, len(validPatterns), invalidCount))
				if len(validPatterns) > 0 {
					v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Successfully loaded %d patterns for platform %s", len(validPatterns), platform))
					for i, pattern := range validPatterns {
						v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("  %s pattern %d: %s", platform, i+1, pattern))
					}
				}
				if invalidCount > 0 {
					v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Skipped %d invalid patterns for platform %s", invalidCount, platform))
				}
			}
		}

		// Store only valid platform patterns
		v.platformPatterns = validPlatforms

		for _, r := range rejected {
			effect := "skipped"
			if r.whole {
				effect = "ignored"
			}
			switch {
			case len(validPlatforms) == 0:
				effect += "; no platform has a valid pattern, so social media detection is off"
			case len(validPlatforms[r.platform]) == 0:
				effect += "; " + r.platform + " has no valid pattern, so " + r.platform + " is not detected"
			}
			v.warnValue(r.path, r.problem, effect)
		}

		// Log overall pattern validation summary
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Social media pattern validation: %d total valid patterns across %d platforms, %d invalid patterns", totalPatterns, len(validPlatforms), totalInvalid))
			if len(validPlatforms) > 0 {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Successfully loaded patterns for platforms: %v", v.getPlatformNames(validPlatforms)))
			}
			if totalInvalid > 0 {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Skipped %d invalid social media patterns during configuration", totalInvalid))
			}
		}

		// Handle case where all configured patterns are invalid - log warning
		if len(validPlatforms) == 0 && len(patterns) > 0 {
			v.logNoSocialMediaPatterns("all configured social media patterns are invalid")
		}

		// Recompile patterns (only valid ones now)
		v.compilePlatformPatterns()
	} else {
		// A present value that is not a map configures nothing, like an absent key, but the
		// operator wrote it.
		if raw := smConfig["platform_patterns"]; raw != nil {
			effect := "ignored"
			if len(v.compiledPatterns) == 0 {
				effect = "ignored; social media detection is off"
			}
			v.warnValue(patternsPath, config.WrongType("a map of platform names to pattern lists", raw), effect)
		}
		// No platform_patterns configuration provided
		if !v.patternsConfigured {
			v.logNoSocialMediaPatterns("no social media patterns configured")
		}
	}

	// Update positive keywords if provided
	if customKeywords, ok := v.configuredStrings(smConfig["positive_keywords"],
		config.ValidatorKeyPath("social_media", "positive_keywords"), "the positive keywords in effect are unchanged"); ok {
		if len(customKeywords) > 0 {
			v.positiveKeywords = customKeywords
			if v.observer != nil && v.observer.Debug() != nil {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Loaded %d custom positive keywords", len(customKeywords)))
			}
		}
	}

	// Update negative keywords if provided
	if customKeywords, ok := v.configuredStrings(smConfig["negative_keywords"],
		config.ValidatorKeyPath("social_media", "negative_keywords"), "the negative keywords in effect are unchanged"); ok {
		if len(customKeywords) > 0 {
			v.negativeKeywords = customKeywords
			if v.observer != nil && v.observer.Debug() != nil {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Loaded %d custom negative keywords", len(customKeywords)))
			}
		}
	}

	// Update platform-specific keywords if provided
	keywordsPath := config.ValidatorKeyPath("social_media", "platform_keywords")
	switch platformKeywords := smConfig["platform_keywords"].(type) {
	case nil:
	case map[string]any:
		customPlatformKeywords := make(map[string][]string)
		platforms := make([]string, 0, len(platformKeywords))
		for platform := range platformKeywords {
			platforms = append(platforms, platform)
		}
		sort.Strings(platforms)
		for _, platform := range platforms {
			keywords, ok := v.configuredStrings(platformKeywords[platform], keywordsPath+"."+platform,
				"it adds no "+platform+" keyword")
			if ok && len(keywords) > 0 {
				customPlatformKeywords[platform] = keywords
			}
		}
		if len(customPlatformKeywords) > 0 {
			v.platformKeywords = customPlatformKeywords
			if v.observer != nil && v.observer.Debug() != nil {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Loaded custom platform keywords for %d platforms", len(customPlatformKeywords)))
			}
		}
	default:
		v.warnValue(keywordsPath, config.WrongType("a map of platform names to keyword lists", platformKeywords),
			"ignored; the platform keywords in effect are unchanged")
	}

	// Update allowlist patterns if provided.
	//
	// "allowlist_patterns" is the documented key; "whitelist_patterns" is still read so
	// existing configuration keeps working. If both are present the inclusive spelling
	// wins, and the older one is ignored rather than merged — a silent union of two lists
	// would make the effective configuration depend on which key the reader noticed.
	// Either key, present but not a list, is recorded; the older one only when it is read.
	allowlistPath := config.ValidatorKeyPath("social_media", "allowlist_patterns")
	allowlistKeyed, ok := smConfig["allowlist_patterns"].([]any)
	if !ok {
		if raw := smConfig["allowlist_patterns"]; raw != nil {
			v.warnValue(allowlistPath, config.WrongType("a list of patterns", raw), "ignored")
		}
		allowlistPath = config.ValidatorKeyPath("social_media", legacyAllowlistKey)
		allowlistKeyed, ok = smConfig["whitelist_patterns"].([]any)
		if raw := smConfig["whitelist_patterns"]; !ok && raw != nil {
			v.warnValue(allowlistPath, config.WrongType("a list of patterns", raw), "ignored")
		}
	}
	if allowlistPatterns := allowlistKeyed; ok {
		customAllowlistPatterns := []string{}
		validAllowlistPatterns := []string{}
		invalidCount := 0
		var rejected []rejectedValue

		for i, patternAny := range allowlistPatterns {
			path := config.ElementPath(allowlistPath, i)
			patternStr, ok := patternAny.(string)
			if !ok {
				rejected = append(rejected, rejectedValue{path: path, problem: config.WrongType("a pattern string", patternAny)})
				continue
			}
			// Add case-insensitive flag if not already present
			processedPattern := v.ensureCaseInsensitive(patternStr)

			// Validate regex pattern
			if _, err := regexp.Compile(processedPattern); err != nil {
				// Log warning for invalid allowlist pattern but continue with valid ones
				if v.observer != nil && v.observer.Debug() != nil {
					v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Invalid allowlist pattern '%s': %v", patternStr, err))
				}
				rejected = append(rejected, rejectedValue{path: path, problem: config.InvalidRegex(err)})
				invalidCount++
				continue
			}
			customAllowlistPatterns = append(customAllowlistPatterns, patternStr)
			validAllowlistPatterns = append(validAllowlistPatterns, processedPattern)
		}

		// An allowlist entry that is dropped excludes nothing: what it would have
		// excluded is reported. `(?<=github\.com/)…` was measured doing exactly that.
		effect := "skipped; what it would have excluded is reported"
		if len(validAllowlistPatterns) == 0 {
			effect += "; no allowlist pattern from this list applies"
		}
		for _, r := range rejected {
			v.warnValue(r.path, r.problem, effect)
		}

		if len(validAllowlistPatterns) > 0 {
			v.allowlistPatterns = customAllowlistPatterns
			v.compileAllowlistPatterns()
			if v.observer != nil && v.observer.Debug() != nil {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Loaded %d valid allowlist patterns (%d invalid patterns skipped)", len(validAllowlistPatterns), invalidCount))
				for i, pattern := range customAllowlistPatterns {
					v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("  Allowlist pattern %d: %s", i+1, pattern))
				}
			}
		} else if invalidCount > 0 {
			// All allowlist patterns were invalid
			if v.observer != nil && v.observer.Debug() != nil {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("All %d configured allowlist patterns are invalid", invalidCount))
			}
		}
	}
}

// legacyAllowlistKey is the older spelling of allowlist_patterns, still read so existing configuration
// keeps working; it names that key in a config warning.
const legacyAllowlistKey = "whitelist_patterns"

// ConfigWarnings returns the configured values Configure could not use, in the order it met them,
// across every Configure call (#903). It records them rather than printing: the caller that owns the
// output prints them, so they reach every entry point and never write into a stream that carries a
// findings document. The slice is a copy.
func (v *Validator) ConfigWarnings() []config.ValueWarning {
	return append([]config.ValueWarning(nil), v.configWarnings...)
}

func (v *Validator) warnValue(path, problem, effect string) {
	v.configWarnings = append(v.configWarnings, config.NewValueWarning(v.warnScope+path, problem, effect))
}

// rejectedValue is a configured entry Configure could not use, held until the effect of dropping it
// is known.
type rejectedValue struct {
	path    string
	problem string
}

// rejectedPattern is a rejected platform_patterns value: one entry, or (whole) the platform's value.
type rejectedPattern struct {
	rejectedValue
	platform string
	whole    bool
}

// configuredStrings reads a configured list of strings, the shape of the keyword keys. ok is false when
// the value is absent, null or not a list, which configures nothing; a value that is present and not a
// list is recorded (unchangedEffect says what stays in place), and so is each entry that is not a string,
// which is skipped as it always was.
func (v *Validator) configuredStrings(raw any, path, unchangedEffect string) (values []string, ok bool) {
	switch list := raw.(type) {
	case nil:
		return nil, false
	case []any:
		values = []string{}
		for i, item := range list {
			s, isString := item.(string)
			if !isString {
				v.warnValue(config.ElementPath(path, i), config.WrongType("a string", item), "skipped")
				continue
			}
			values = append(values, s)
		}
		return values, true
	default:
		v.warnValue(path, config.WrongType("a list of strings", raw), "ignored; "+unchangedEffect)
		return nil, false
	}
}

// ValidateContent validates preprocessed content for social media references
func (v *Validator) ValidateContent(content string, originalPath string) ([]detector.Match, error) {
	// Backward-compatible shim: run with a background context (never cancels).
	return v.ValidateContentCtx(stdctx.Background(), content, originalPath)
}

// ValidateContentCtx implements execguard.ContextAwareValidator: the context-aware
// form of ValidateContent, polling ctx once per line (inside detectPatternsByLine)
// so a runaway multi-line scan is reclaimed promptly (v2 Phase 3). On cancellation
// the line loop stops and the partial per-line matches gathered so far are
// clustered and returned along with ctx.Err().
func (v *Validator) ValidateContentCtx(ctx stdctx.Context, content string, originalPath string) ([]detector.Match, error) {
	var finishTiming func(bool, map[string]any)
	if v.observer != nil {
		finishTiming = v.observer.StartTiming("social_media_validator", "validate_content", originalPath)
	}

	// Enhanced error handling and memory management for large files
	defer func() {
		if r := recover(); r != nil {
			// Log panic recovery for debugging
			if v.observer != nil && v.observer.Debug() != nil {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Recovered from panic in ValidateContent for %s: %v", originalPath, r))
			}
			if os.Getenv("FERRET_DEBUG") == "1" {
				fmt.Fprintf(os.Stderr, "[ERROR] Social Media: ValidateContent panic: %v\n", r)
			}
		}
	}()

	// Memory management and monitoring for large files
	contentLength := len(content)
	if contentLength > 50*1024*1024 { // 50MB threshold
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Processing large file %s (%d MB) - enabling memory optimization", originalPath, contentLength/(1024*1024)))
		}
		if os.Getenv("FERRET_DEBUG") == "1" {
			fmt.Fprintf(os.Stderr, "[INFO] Social Media: Processing large file %d MB\n", contentLength/(1024*1024))
		}

		// Monitor memory usage for very large files
		v.monitorMemoryUsage("large_file_processing", map[string]any{
			"file_size_mb": contentLength / (1024 * 1024),
			"file_path":    originalPath,
		})
	}

	// Check if patterns are configured before processing
	if !v.patternsConfigured || len(v.compiledPatterns) == 0 {
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("No social media patterns configured for %s - returning empty results", originalPath))
		}
		if finishTiming != nil {
			finishTiming(true, map[string]any{"match_count": 0, "content_length": contentLength, "patterns_configured": false})
		}
		return []detector.Match{}, nil
	}

	// Use line-based processing for social media pattern detection with error handling
	lineMatches, err := v.detectPatternsByLineWithErrorHandling(ctx, content, originalPath)
	if err != nil {
		// Log error but continue with empty results for graceful degradation
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Pattern detection failed for %s: %v", originalPath, err))
		}
		if os.Getenv("FERRET_DEBUG") == "1" {
			fmt.Fprintf(os.Stderr, "[ERROR] Social Media: Pattern detection failed: %v\n", err)
		}
		if finishTiming != nil {
			finishTiming(false, map[string]any{"match_count": 0, "content_length": contentLength, "error": err.Error()})
		}
		return []detector.Match{}, nil
	}

	// Process line matches for social media profile clustering with error handling
	processedMatches, err := v.processLineMatchesWithClusteringAndErrorHandling(lineMatches, originalPath)
	if err != nil {
		// Log error but return individual matches for graceful degradation
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Clustering failed for %s, using individual matches: %v", originalPath, err))
		}
		if os.Getenv("FERRET_DEBUG") == "1" {
			fmt.Fprintf(os.Stderr, "[WARN] Social Media: Clustering failed: %v\n", err)
		}
		// Fallback to flattened individual matches, in the same deterministic
		// line order as the clustering path so a clustering failure does not
		// reintroduce the map-order nondeterminism this fixes.
		processedMatches = flattenLineMatchesSorted(lineMatches)
	}

	// Performance monitoring and memory cleanup
	if finishTiming != nil {
		finishTiming(true, map[string]any{
			"match_count":        len(processedMatches),
			"content_length":     contentLength,
			"patterns_used":      len(v.compiledPatterns),
			"clustering_enabled": v.clusteringConfig.Enabled,
		})
	}

	// Memory cleanup for large files
	if contentLength > 50*1024*1024 {
		// Force garbage collection for large files to free memory
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Completed processing large file %s - memory cleanup initiated", originalPath))
		}
	}

	// If the scan was cancelled/timed out mid-line-loop, the detection above
	// returned only the lines processed before the deadline. Surface ctx.Err() so
	// the caller records incomplete coverage (v2 Phase 3); the clustered partial
	// matches are still returned.
	if ctx.Err() != nil {
		return processedMatches, ctx.Err()
	}

	return processedMatches, nil
}

// detectPatternsByLineWithErrorHandling wraps detectPatternsByLine with comprehensive error handling
func (v *Validator) detectPatternsByLineWithErrorHandling(ctx stdctx.Context, content string, originalPath string) (map[int][]detector.Match, error) {
	defer func() {
		if r := recover(); r != nil {
			// Log panic recovery for debugging
			if v.observer != nil && v.observer.Debug() != nil {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Recovered from panic in detectPatternsByLine for %s: %v", originalPath, r))
			}
			if os.Getenv("FERRET_DEBUG") == "1" {
				fmt.Fprintf(os.Stderr, "[ERROR] Social Media: Pattern detection panic: %v\n", r)
			}
		}
	}()

	// Check for empty content
	if len(content) == 0 {
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Empty content for %s - returning empty results", originalPath))
		}
		return make(map[int][]detector.Match), nil
	}

	// Check if patterns are available
	if len(v.compiledPatterns) == 0 {
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("No compiled patterns available for %s", originalPath))
		}
		return make(map[int][]detector.Match), nil
	}

	// Call the original method with error handling
	lineMatches := v.detectPatternsByLine(ctx, content, originalPath)
	return lineMatches, nil
}

// processLineMatchesWithClusteringAndErrorHandling wraps clustering with comprehensive error handling
func (v *Validator) processLineMatchesWithClusteringAndErrorHandling(lineMatches map[int][]detector.Match, originalPath string) ([]detector.Match, error) {
	defer func() {
		if r := recover(); r != nil {
			// Log panic recovery for debugging
			if v.observer != nil && v.observer.Debug() != nil {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Recovered from panic in clustering for %s: %v", originalPath, r))
			}
			if os.Getenv("FERRET_DEBUG") == "1" {
				fmt.Fprintf(os.Stderr, "[ERROR] Social Media: Clustering panic: %v\n", r)
			}
		}
	}()

	// Check for empty line matches
	if len(lineMatches) == 0 {
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("No line matches for clustering in %s", originalPath))
		}
		return []detector.Match{}, nil
	}

	// Call the original method with error handling
	processedMatches := v.processLineMatchesWithClustering(lineMatches, originalPath)
	return processedMatches, nil
}

// flattenLineMatchesSorted flattens a line-keyed match map into a single slice
// in ascending line order. Ranging over the map directly is nondeterministic
// (Go randomizes map iteration), and every consumer of this slice — the greedy
// first-wins clustering above all — is order sensitive, so the flatten must be
// ordered. Within a line the slice is already in a stable order (see
// processLineForAllPatterns), so preserving it here is enough.
func flattenLineMatchesSorted(lineMatches map[int][]detector.Match) []detector.Match {
	lineNums := make([]int, 0, len(lineMatches))
	total := 0
	for ln, matches := range lineMatches {
		lineNums = append(lineNums, ln)
		total += len(matches)
	}
	sort.Ints(lineNums)

	all := make([]detector.Match, 0, total)
	for _, ln := range lineNums {
		all = append(all, lineMatches[ln]...)
	}
	return all
}

// processLineMatchesWithClustering processes line-based matches and applies social media profile clustering
// This method groups related social media matches and reconstructs fragmented profile references
func (v *Validator) processLineMatchesWithClustering(lineMatches map[int][]detector.Match, originalPath string) []detector.Match {
	// Flatten line matches into a single slice for clustering analysis, in
	// ascending line order. Ranging over the map directly would hand the greedy
	// clustering a randomly-permuted slice, and because cluster seeding is
	// first-wins over slice position, the partition (and thus how many rows
	// collapse into a single SOCIAL_MEDIA_CLUSTER) would change every run.
	allMatches := flattenLineMatchesSorted(lineMatches)

	// If clustering is disabled or we have no matches, return flattened matches
	if !v.clusteringConfig.Enabled || len(allMatches) == 0 {
		return allMatches
	}

	// If we only have one match, no clustering needed
	if len(allMatches) == 1 {
		return allMatches
	}

	// Clustering is an O(M^2) best-effort enrichment. On a degenerate input with
	// thousands of matches it dominates runtime without changing whether a
	// finding is reported, so above the cap we return matches individually.
	// Real documents stay far below this bound, so behavior is unchanged there.
	if len(allMatches) > maxClusterMatches {
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia",
				fmt.Sprintf("Skipping clustering for %s: %d matches exceeds cap %d; returning individual matches",
					originalPath, len(allMatches), maxClusterMatches))
		}
		return allMatches
	}

	// Group matches by potential clusters
	clusterGroups := v.identifyProfileClusters(allMatches)

	var processedMatches []detector.Match

	// Process each cluster group
	for _, clusterGroup := range clusterGroups {
		if len(clusterGroup) == 1 {
			// Single match - no clustering needed
			processedMatches = append(processedMatches, clusterGroup[0])
		} else {
			// Multiple matches - analyze for clustering
			analysis := v.analyzeSocialMediaClusteringContext(clusterGroup)

			if analysis.ShouldReconstruct {
				// Reconstruct the cluster into a single match
				reconstructedMatch, err := v.reconstructSocialMediaClusterWithFallback(clusterGroup)
				if err != nil {
					// Fallback: add individual matches if reconstruction fails
					if v.observer != nil && v.observer.Debug() != nil {
						v.observer.Debug().LogDetail("socialmedia",
							fmt.Sprintf("Social media cluster reconstruction failed, using individual matches: %v", err))
					}
					processedMatches = append(processedMatches, clusterGroup...)
				} else {
					// Add the reconstructed cluster match
					processedMatches = append(processedMatches, reconstructedMatch)
				}
			} else {
				// Don't reconstruct - add individual matches
				processedMatches = append(processedMatches, clusterGroup...)
			}
		}
	}

	return processedMatches
}

// CalculateConfidence implements the detector.Validator interface.
//
// The interface hands over only the matched text, so the platform has to be re-derived
// here. The scanner's own path does not come through this entry point: it calls
// calculateConfidenceForPlatform with the platform its pattern loop already knows, which
// is both correct and independent of map order. See #390.
func (v *Validator) CalculateConfidence(match string) (float64, map[string]bool) {
	return v.calculateConfidenceForPlatform(match, v.identifyPlatform(match))
}

// calculateConfidenceForPlatform scores a match against a KNOWN platform.
//
// Roughly ten validations below are platform-specific — validateURLFormat, validateDomain,
// validateUsernameFormat, validatePatternSpecificity and friends — so the platform is not
// a label on the result, it is an input to the score. Feeding it a re-derived guess made
// the score a function of Go's map iteration order: for
// "https://www.youtube.com/@handle", which the youtube URL pattern AND twitter's bare
// "@handle" pattern both match, the same input in 30 identical runs of one binary scored
// 100 in 18 runs and 17 in 12, and the split reached the report as the
// original_confidences metadata.
func (v *Validator) calculateConfidenceForPlatform(match string, platform string) (float64, map[string]bool) {
	checks := make(map[string]bool)
	var confidence float64 = 0

	// Enhanced error handling for confidence calculation
	defer func() {
		if r := recover(); r != nil {
			// Log panic recovery for debugging
			if v.observer != nil && v.observer.Debug() != nil {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Recovered from panic in CalculateConfidence for match [HIDDEN] (len=%d): %v", len(match), r))
			}
			if v.isDebugEnabled() {
				fmt.Fprintf(os.Stderr, "[ERROR] Social Media Validator: Panic in confidence calculation\n")
				fmt.Fprintf(os.Stderr, "[ERROR]   Match: [HIDDEN] (len=%d)\n", len(match))
				fmt.Fprintf(os.Stderr, "[ERROR]   Panic: %v\n", r)
				fmt.Fprintf(os.Stderr, "[ERROR]   Action: Returning low confidence for safety\n")
			}
		}
	}()

	// Input validation
	if match == "" {
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", "Empty match provided to CalculateConfidence")
		}
		checks["valid_input"] = false
		return 0.0, checks
	}
	checks["valid_input"] = true

	// The platform is supplied by the caller; see the doc comment above for why it must
	// not be re-derived here.
	if platform == "" {
		// Unknown platform - assign low confidence with enhanced logging
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Unknown platform for match [HIDDEN] (len=%d)", len(match)))
		}
		if v.isDebugEnabled() {
			fmt.Fprintf(os.Stderr, "[DEBUG] Social Media Validator: Unknown platform for match [HIDDEN] (len=%d)\n", len(match))
		}
		checks["platform_identified"] = false
		return 10.0, checks
	}
	checks["platform_identified"] = true

	// Base confidence adjustment based on platform type
	platformBonus := v.getPlatformConfidenceBonus(platform)
	confidence += platformBonus

	// Validate URL format if it's a URL
	if strings.HasPrefix(strings.ToLower(match), "http://") || strings.HasPrefix(strings.ToLower(match), "https://") {
		checks["valid_url_format"] = v.validateURLFormat(match, platform)
		if checks["valid_url_format"] {
			confidence += 30.0
		} else {
			confidence -= 10.0 // Penalty for invalid URL format
		}
	} else {
		// Non-URL patterns (handles, etc.)
		checks["valid_url_format"] = false
		confidence += 15.0 // Lower base confidence for non-URL patterns
	}

	// Validate username format
	username := v.extractUsername(match, platform)
	if username != "" {
		checks["valid_username_format"] = v.validateUsernameFormat(username, platform)
		if checks["valid_username_format"] {
			confidence += 25.0
		} else {
			confidence -= 15.0 // Penalty for invalid username format
		}
	} else {
		checks["valid_username_format"] = false
		confidence -= 5.0 // Small penalty for no extractable username
	}

	// Platform-specific validation with enhanced checks
	checks["platform_specific_validation"] = v.validatePlatformSpecific(match, platform)
	if checks["platform_specific_validation"] {
		confidence += 20.0
	} else {
		confidence -= 10.0 // Penalty for failing platform-specific validation
	}

	// Pattern specificity check with false positive prevention
	checks["pattern_specificity"] = v.validatePatternSpecificity(match, platform)
	if checks["pattern_specificity"] {
		confidence += 15.0
	} else {
		confidence -= 20.0 // Strong penalty for non-specific patterns
	}

	// Length and character validation
	checks["reasonable_length"] = v.validateReasonableLength(match, platform)
	if checks["reasonable_length"] {
		confidence += 10.0
	} else {
		confidence -= 15.0 // Penalty for unreasonable length
	}

	// Additional validation checks for enhanced accuracy
	checks["domain_validation"] = v.validateDomain(match, platform)
	if checks["domain_validation"] {
		confidence += 12.0
	} else {
		confidence -= 8.0 // Penalty for invalid domain
	}

	// Character set validation
	checks["valid_character_set"] = v.validateCharacterSet(match, platform)
	if checks["valid_character_set"] {
		confidence += 8.0
	} else {
		confidence -= 12.0 // Penalty for invalid characters
	}

	// Path structure validation for URLs
	checks["valid_path_structure"] = v.validatePathStructure(match, platform)
	if checks["valid_path_structure"] {
		confidence += 10.0
	} else {
		confidence -= 8.0 // Penalty for invalid path structure
	}

	// False positive detection
	checks["not_false_positive"] = v.validateNotFalsePositive(match, platform)
	if !checks["not_false_positive"] {
		confidence -= 30.0 // Strong penalty for likely false positives
	}

	// Ensure confidence stays within reasonable bounds
	if confidence > 100 {
		confidence = 100
	} else if confidence < 0 {
		confidence = 0
	}

	return confidence, checks
}

// sortedCompiledPlatforms returns the configured platform names in a stable order.
//
// Computed once per pattern-compilation rather than per call: identifyPlatform sits on a
// per-match path, and sorting there would allocate for every match on every line.
// compilePatterns resets this alongside compiledPatterns, so the two cannot disagree.
func (v *Validator) sortedCompiledPlatforms() []string {
	return v.sortedPlatforms
}

// rebuildSortedPlatforms recomputes the cache from compiledPatterns. Called wherever
// compiledPatterns is finalised, never from a per-match path: a lazily-populated cache
// would be a write on the scanning path, and validators are shared across the
// per-file goroutines.
func (v *Validator) rebuildSortedPlatforms() {
	names := make([]string, 0, len(v.compiledPatterns))
	for platform := range v.compiledPatterns {
		names = append(names, platform)
	}
	sort.Strings(names)
	v.sortedPlatforms = names
}

// identifyPlatform determines which platform a match belongs to
func (v *Validator) identifyPlatform(match string) string {
	matchLower := strings.ToLower(match)

	// Longest match wins, over platforms visited in sorted order.
	//
	// This used to range v.compiledPatterns and return the first platform whose pattern
	// matched anywhere. Both halves of that were wrong for an overlapping match. Go
	// randomizes map iteration, so the answer varied run to run; and "matched anywhere"
	// treats a substring hit as equal to a whole-string hit, so twitter's bare "@handle"
	// pattern competed with youtube's full URL pattern on
	// "https://www.youtube.com/@handle" — a 7-character match against a 36-character one.
	//
	// Preferring the longest matched span resolves it on evidence rather than on order:
	// the platform whose pattern explains more of the value wins. Sorted iteration then
	// makes the remaining ties (two platforms matching the same span length) fall to the
	// lexicographically first platform, so the result is a function of the input alone.
	best, bestLen := "", 0
	for _, platform := range v.sortedCompiledPlatforms() {
		for _, regex := range v.compiledPatterns[platform] {
			loc := regex.FindStringIndex(match)
			if loc == nil {
				continue
			}
			span := loc[1] - loc[0]
			if span == len(match) {
				// Spans the whole value; nothing can beat it, and sorted order means the
				// first such platform is always the same one.
				return platform
			}
			if span > bestLen {
				best, bestLen = platform, span
			}
		}
	}
	if best != "" {
		return best
	}

	// Fallback: identify by domain/content
	if strings.Contains(matchLower, "linkedin.com") {
		return "linkedin"
	}
	if strings.Contains(matchLower, "twitter.com") || strings.Contains(matchLower, "x.com") {
		return "twitter"
	}
	// Handle Twitter handles that start with @
	if strings.HasPrefix(match, "@") && len(match) >= 2 && len(match) <= 16 {
		return "twitter"
	}
	if strings.Contains(matchLower, "github.com") || strings.Contains(matchLower, "github.io") {
		return "github"
	}
	if strings.Contains(matchLower, "facebook.com") || strings.Contains(matchLower, "fb.com") {
		return "facebook"
	}
	if strings.Contains(matchLower, "instagram.com") || strings.Contains(matchLower, "instagr.am") {
		return "instagram"
	}
	if strings.Contains(matchLower, "youtube.com") {
		return "youtube"
	}
	if strings.Contains(matchLower, "tiktok.com") {
		return "tiktok"
	}
	if strings.Contains(matchLower, "discord.gg") || strings.Contains(matchLower, "discord.com") {
		return "discord"
	}
	if strings.Contains(matchLower, "reddit.com") {
		return "reddit"
	}
	if strings.Contains(matchLower, "threads.net") {
		return "threads"
	}
	if strings.Contains(matchLower, "bsky.app") {
		return "bluesky"
	}
	if strings.Contains(matchLower, "mastodon.social") || strings.Contains(matchLower, "mastodon.online") ||
		strings.Contains(matchLower, "mstdn.social") || strings.Contains(matchLower, "fosstodon.org") {
		return "mastodon"
	}

	return ""
}

// validateURLFormat validates the URL format for the specific platform
func (v *Validator) validateURLFormat(match string, platform string) bool {
	matchLower := strings.ToLower(match)

	// Basic URL format validation
	if !strings.HasPrefix(matchLower, "http://") && !strings.HasPrefix(matchLower, "https://") {
		return false
	}

	// Platform-specific URL validation
	switch platform {
	case "linkedin", "linkedin_patterns":
		return strings.Contains(matchLower, "linkedin.com") &&
			(strings.Contains(matchLower, "/in/") || strings.Contains(matchLower, "/company/") || strings.Contains(matchLower, "/pub/"))

	case "twitter", "twitter_patterns":
		return (strings.Contains(matchLower, "twitter.com") || strings.Contains(matchLower, "x.com")) &&
			!strings.Contains(matchLower, "/status/") // Exclude tweet URLs

	case "github", "github_patterns":
		return strings.Contains(matchLower, "github.com") || strings.Contains(matchLower, "github.io")

	case "facebook", "facebook_patterns":
		return (strings.Contains(matchLower, "facebook.com") || strings.Contains(matchLower, "fb.com")) &&
			!strings.Contains(matchLower, "/posts/") // Exclude post URLs

	case "instagram", "instagram_patterns":
		return (strings.Contains(matchLower, "instagram.com") || strings.Contains(matchLower, "instagr.am")) &&
			!strings.Contains(matchLower, "/p/") // Exclude post URLs

	case "youtube", "youtube_patterns":
		return strings.Contains(matchLower, "youtube.com") &&
			(strings.Contains(matchLower, "/user/") || strings.Contains(matchLower, "/c/") ||
				strings.Contains(matchLower, "/channel/") || strings.Contains(matchLower, "/@"))

	case "tiktok", "tiktok_patterns":
		return strings.Contains(matchLower, "tiktok.com")

	default:
		return true // Generic validation for other platforms
	}
}

// validateUsernameFormat validates the username format for the specific platform
func (v *Validator) validateUsernameFormat(username string, platform string) bool {
	if username == "" {
		return false
	}

	// Platform-specific username validation
	switch platform {
	case "linkedin", "linkedin_patterns":
		// LinkedIn usernames: alphanumeric, hyphens, underscores
		return reAlnumUnderscoreDash.MatchString(username) && len(username) >= 3 && len(username) <= 100

	case "twitter", "twitter_patterns":
		// Twitter usernames: alphanumeric, underscores, 1-15 characters
		return reAlnumUnderscore.MatchString(username) && len(username) >= 1 && len(username) <= 15

	case "github", "github_patterns":
		// GitHub usernames: alphanumeric, hyphens, cannot start/end with hyphen
		return reAlnumInnerDash.MatchString(username) && len(username) >= 1 && len(username) <= 39

	case "facebook", "facebook_patterns":
		// Facebook usernames: alphanumeric, dots, underscores
		return reAlnumDotUnderscore.MatchString(username) && len(username) >= 5 && len(username) <= 50

	case "instagram", "instagram_patterns":
		// Instagram usernames: alphanumeric, dots, underscores, 1-30 characters
		return reAlnumUnderscoreDot.MatchString(username) && len(username) >= 1 && len(username) <= 30

	case "youtube", "youtube_patterns":
		// YouTube usernames: alphanumeric, hyphens, underscores
		return reAlnumUnderscoreDash.MatchString(username) && len(username) >= 1 && len(username) <= 100

	case "tiktok", "tiktok_patterns":
		// TikTok usernames: alphanumeric, dots, underscores, 2-24 characters
		return reAlnumUnderscoreDot.MatchString(username) && len(username) >= 2 && len(username) <= 24

	default:
		// Generic username validation
		return reAlnumDotUnderscoreDash.MatchString(username) && len(username) >= 1 && len(username) <= 100
	}
}

// validatePlatformSpecific performs comprehensive platform-specific validation checks
func (v *Validator) validatePlatformSpecific(match string, platform string) bool {
	matchLower := strings.ToLower(match)

	switch platform {
	case "linkedin", "linkedin_patterns":
		return v.validateLinkedInSpecific(match, matchLower)

	case "twitter", "twitter_patterns":
		return v.validateTwitterSpecific(match, matchLower)

	case "github", "github_patterns":
		return v.validateGitHubSpecific(match, matchLower)

	case "facebook", "facebook_patterns":
		return v.validateFacebookSpecific(match, matchLower)

	case "instagram", "instagram_patterns":
		return v.validateInstagramSpecific(match, matchLower)

	case "youtube", "youtube_patterns":
		return v.validateYouTubeSpecific(match, matchLower)

	case "tiktok", "tiktok_patterns":
		return v.validateTikTokSpecific(match, matchLower)

	case "discord", "discord_patterns":
		return v.validateDiscordSpecific(match, matchLower)

	case "reddit", "reddit_patterns":
		return v.validateRedditSpecific(match, matchLower)

	default:
		return true // Generic validation passes
	}
}

// validateLinkedInSpecific performs comprehensive LinkedIn URL and handle validation
func (v *Validator) validateLinkedInSpecific(match string, matchLower string) bool {
	// Personal profile URLs: linkedin.com/in/username
	if strings.Contains(matchLower, "/in/") {
		// No double slashes
		if strings.Contains(matchLower, "/in//") {
			return false
		}
		// Extract and validate username
		parts := strings.Split(matchLower, "/in/")
		if len(parts) > 1 {
			username := strings.Split(parts[1], "/")[0]
			if username == "" || len(username) < 3 || len(username) > 100 {
				return false
			}
			// LinkedIn usernames: alphanumeric, hyphens, underscores
			return reAlnumUnderscoreDash.MatchString(username)
		}
		return false
	}

	// Company page URLs: linkedin.com/company/companyname
	if strings.Contains(matchLower, "/company/") {
		// No double slashes
		if strings.Contains(matchLower, "/company//") {
			return false
		}
		// Extract and validate company name
		parts := strings.Split(matchLower, "/company/")
		if len(parts) > 1 {
			companyName := strings.Split(parts[1], "/")[0]
			if companyName == "" || len(companyName) < 2 || len(companyName) > 100 {
				return false
			}
			// Company names: alphanumeric, hyphens, underscores
			return reAlnumUnderscoreDash.MatchString(companyName)
		}
		return false
	}

	// Public profile URLs: linkedin.com/pub/name/...
	if strings.Contains(matchLower, "/pub/") {
		// No double slashes
		if strings.Contains(matchLower, "/pub//") {
			return false
		}
		// Extract and validate pub path
		parts := strings.Split(matchLower, "/pub/")
		if len(parts) > 1 {
			pubPath := strings.Split(parts[1], "?")[0] // Remove query parameters
			if pubPath == "" || len(pubPath) < 3 {
				return false
			}
			// Pub paths can contain slashes and alphanumeric characters
			return reAlnumUnderscoreSlashDash.MatchString(pubPath)
		}
		return false
	}

	// School pages: linkedin.com/school/schoolname
	if strings.Contains(matchLower, "/school/") {
		// No double slashes
		if strings.Contains(matchLower, "/school//") {
			return false
		}
		// Extract and validate school name
		parts := strings.Split(matchLower, "/school/")
		if len(parts) > 1 {
			schoolName := strings.Split(parts[1], "/")[0]
			if schoolName == "" || len(schoolName) < 2 || len(schoolName) > 100 {
				return false
			}
			// School names: alphanumeric, hyphens, underscores
			return reAlnumUnderscoreDash.MatchString(schoolName)
		}
		return false
	}

	return true
}

// validateTwitterSpecific performs comprehensive Twitter/X handle and URL validation
func (v *Validator) validateTwitterSpecific(match string, matchLower string) bool {
	// Handle format: @username
	if strings.HasPrefix(match, "@") {
		username := match[1:]
		// Twitter handles: 1-15 characters, alphanumeric and underscores only
		if len(username) < 1 || len(username) > 15 {
			return false
		}
		// Must start with letter or number, can contain underscores
		return reAlnumUnderscore.MatchString(username) &&
			!strings.HasPrefix(username, "_") && !strings.HasSuffix(username, "_")
	}

	// Profile URLs: twitter.com/username or x.com/username
	if strings.Contains(matchLower, "twitter.com/") || strings.Contains(matchLower, "x.com/") {
		// Extract username from URL
		parts := strings.Split(matchLower, "/")
		if len(parts) < 4 {
			return false
		}
		username := parts[3]

		// Skip tweet URLs and other non-profile paths
		if strings.Contains(matchLower, "/status/") || strings.Contains(matchLower, "/i/") ||
			strings.Contains(matchLower, "/search") || strings.Contains(matchLower, "/hashtag/") {
			return false
		}

		// Validate username format
		if len(username) < 1 || len(username) > 15 {
			return false
		}
		return reAlnumUnderscore.MatchString(username) &&
			!strings.HasPrefix(username, "_") && !strings.HasSuffix(username, "_")
	}

	return true
}

// validateGitHubSpecific performs comprehensive GitHub username and repository URL validation
func (v *Validator) validateGitHubSpecific(match string, matchLower string) bool {
	// GitHub repository URLs: github.com/username or github.com/username/repository
	if strings.Contains(matchLower, "github.com/") {
		parts := strings.Split(matchLower, "github.com/")
		if len(parts) < 2 {
			return false
		}

		pathParts := strings.Split(parts[1], "/")
		if len(pathParts) < 1 || pathParts[0] == "" {
			return false
		}

		username := pathParts[0]

		// GitHub usernames: 1-39 characters, alphanumeric and hyphens, cannot start/end with hyphen
		if len(username) < 1 || len(username) > 39 {
			return false
		}
		if strings.HasPrefix(username, "-") || strings.HasSuffix(username, "-") {
			return false
		}
		if !reAlnumDash.MatchString(username) {
			return false
		}

		// If repository name is present, validate it too
		if len(pathParts) > 1 && pathParts[1] != "" {
			repoName := pathParts[1]
			// Repository names: alphanumeric, hyphens, underscores, dots
			if len(repoName) > 100 {
				return false
			}
			if !reAlnumDotUnderscoreDash.MatchString(repoName) {
				return false
			}
		}

		return true
	}

	// GitHub Pages: username.github.io
	if strings.Contains(matchLower, ".github.io") {
		// Extract username from subdomain
		parts := strings.Split(matchLower, ".")
		if len(parts) < 3 {
			return false
		}

		// Find the part before .github.io
		for i, part := range parts {
			if part == "github" && i+1 < len(parts) && parts[i+1] == "io" {
				if i == 0 {
					return false // No username
				}
				username := parts[i-1]
				// Remove protocol if present
				if strings.Contains(username, "//") {
					username = strings.Split(username, "//")[1]
				}

				// Validate GitHub username format
				if len(username) < 1 || len(username) > 39 {
					return false
				}
				if strings.HasPrefix(username, "-") || strings.HasSuffix(username, "-") {
					return false
				}
				return reAlnumDash.MatchString(username)
			}
		}
		return false
	}

	return true
}

// validateFacebookSpecific performs comprehensive Facebook profile URL and ID validation
func (v *Validator) validateFacebookSpecific(match string, matchLower string) bool {
	// Numeric ID format: facebook.com/profile.php?id=123456789
	if strings.Contains(matchLower, "profile.php?id=") {
		// Extract and validate numeric ID
		idMatch := reFacebookProfileID.FindStringSubmatch(matchLower)
		if len(idMatch) < 2 {
			return false
		}
		id := idMatch[1]
		// Facebook numeric IDs are typically 15-17 digits
		return len(id) >= 10 && len(id) <= 20
	}

	// Username format: facebook.com/username or fb.com/username
	if strings.Contains(matchLower, "facebook.com/") || strings.Contains(matchLower, "fb.com/") {
		// Extract username from URL
		parts := strings.Split(matchLower, "/")
		if len(parts) < 4 {
			return false
		}
		username := parts[3]

		// Skip post URLs and other non-profile paths
		if strings.Contains(matchLower, "/posts/") || strings.Contains(matchLower, "/photos/") ||
			strings.Contains(matchLower, "/videos/") || username == "profile.php" {
			return false
		}

		// Facebook usernames: 5-50 characters, alphanumeric, dots, underscores
		if len(username) < 5 || len(username) > 50 {
			return false
		}
		return reAlnumDotUnderscore.MatchString(username) &&
			!strings.HasPrefix(username, ".") && !strings.HasSuffix(username, ".")
	}

	return true
}

// validateInstagramSpecific performs comprehensive Instagram username and URL validation
func (v *Validator) validateInstagramSpecific(match string, matchLower string) bool {
	// Instagram URLs: instagram.com/username/ or instagr.am/username/
	if strings.Contains(matchLower, "instagram.com/") || strings.Contains(matchLower, "instagr.am/") {
		// No double slashes
		if strings.Contains(matchLower, "//") && !strings.Contains(matchLower, "://") {
			return false
		}

		// Extract username
		var username string
		if strings.Contains(matchLower, "instagram.com/") {
			parts := strings.Split(matchLower, "instagram.com/")
			if len(parts) > 1 {
				username = strings.Split(parts[1], "/")[0]
			}
		} else if strings.Contains(matchLower, "instagr.am/") {
			parts := strings.Split(matchLower, "instagr.am/")
			if len(parts) > 1 {
				username = strings.Split(parts[1], "/")[0]
			}
		}

		if username == "" {
			return false
		}

		// Skip post URLs and other non-profile paths
		if strings.Contains(matchLower, "/p/") || strings.Contains(matchLower, "/reel/") ||
			strings.Contains(matchLower, "/tv/") || strings.Contains(matchLower, "/stories/") {
			return false
		}

		// Instagram usernames: 1-30 characters, alphanumeric, dots, underscores
		if len(username) < 1 || len(username) > 30 {
			return false
		}
		return reAlnumUnderscoreDot.MatchString(username) &&
			!strings.HasPrefix(username, ".") && !strings.HasSuffix(username, ".") &&
			!strings.Contains(username, "..")
	}

	return true
}

// validateYouTubeSpecific performs comprehensive YouTube channel URL and handle validation
func (v *Validator) validateYouTubeSpecific(match string, matchLower string) bool {
	// Channel URLs: youtube.com/user/name, youtube.com/c/name, youtube.com/channel/id
	if strings.Contains(matchLower, "youtube.com/") {
		// User channels: youtube.com/user/username
		if strings.Contains(matchLower, "/user/") {
			parts := strings.Split(matchLower, "/user/")
			if len(parts) > 1 {
				username := strings.Split(parts[1], "/")[0]
				if len(username) < 1 || len(username) > 100 {
					return false
				}
				return reAlnumUnderscoreDash.MatchString(username)
			}
			return false
		}

		// Custom channels: youtube.com/c/channelname
		if strings.Contains(matchLower, "/c/") {
			parts := strings.Split(matchLower, "/c/")
			if len(parts) > 1 {
				channelName := strings.Split(parts[1], "/")[0]
				if len(channelName) < 1 || len(channelName) > 100 {
					return false
				}
				return reAlnumUnderscoreDash.MatchString(channelName)
			}
			return false
		}

		// Channel IDs: youtube.com/channel/UCxxxxxxxxxxxxxxxxxxxxx
		if strings.Contains(matchLower, "/channel/") {
			parts := strings.Split(matchLower, "/channel/")
			if len(parts) > 1 {
				channelID := strings.Split(parts[1], "/")[0]
				// YouTube channel IDs are typically 24 characters starting with UC
				if len(channelID) != 24 || !strings.HasPrefix(channelID, "UC") {
					return false
				}
				return reYouTubeChannelID.MatchString(channelID)
			}
			return false
		}

		// Handle format: youtube.com/@username
		if strings.Contains(matchLower, "/@") {
			parts := strings.Split(matchLower, "/@")
			if len(parts) > 1 {
				handle := strings.Split(parts[1], "/")[0]
				if len(handle) < 3 || len(handle) > 30 {
					return false
				}
				return reAlnumUnderscoreDash.MatchString(handle)
			}
			return false
		}
	}

	return true
}

// validateTikTokSpecific performs comprehensive TikTok handle and URL validation
func (v *Validator) validateTikTokSpecific(match string, matchLower string) bool {
	// Handle format: tiktok.com/@username
	if strings.Contains(matchLower, "/@") {
		// No double slashes
		if strings.Contains(matchLower, "//@") {
			return false
		}

		parts := strings.Split(matchLower, "/@")
		if len(parts) > 1 {
			username := strings.Split(parts[1], "/")[0]
			// TikTok usernames: 2-24 characters, alphanumeric, dots, underscores
			if len(username) < 2 || len(username) > 24 {
				return false
			}
			return reAlnumUnderscoreDot.MatchString(username) &&
				!strings.HasPrefix(username, ".") && !strings.HasSuffix(username, ".") &&
				!strings.Contains(username, "..")
		}
		return false
	}

	// Short URLs: tiktok.com/t/shortcode
	if strings.Contains(matchLower, "/t/") {
		parts := strings.Split(matchLower, "/t/")
		if len(parts) > 1 {
			shortCode := strings.Split(parts[1], "/")[0]
			// TikTok short codes are typically 9-10 alphanumeric characters
			if len(shortCode) < 8 || len(shortCode) > 12 {
				return false
			}
			return reAlnum.MatchString(shortCode)
		}
		return false
	}

	return true
}

// validateDiscordSpecific performs comprehensive Discord server and user validation
func (v *Validator) validateDiscordSpecific(match string, matchLower string) bool {
	// Discord server invites: discord.gg/invitecode
	if strings.Contains(matchLower, "discord.gg/") {
		parts := strings.Split(matchLower, "discord.gg/")
		if len(parts) > 1 {
			inviteCode := strings.Split(parts[1], "/")[0]
			// Discord invite codes are typically 6-10 alphanumeric characters
			if len(inviteCode) < 6 || len(inviteCode) > 10 {
				return false
			}
			return reAlnum.MatchString(inviteCode)
		}
		return false
	}

	// Discord user profiles: discord.com/users/userid
	if strings.Contains(matchLower, "discord.com/users/") {
		parts := strings.Split(matchLower, "/users/")
		if len(parts) > 1 {
			userID := strings.Split(parts[1], "/")[0]
			// Discord user IDs are 17-19 digit numbers (snowflakes)
			if len(userID) < 17 || len(userID) > 19 {
				return false
			}
			return reAllDigits.MatchString(userID)
		}
		return false
	}

	return true
}

// validateRedditSpecific performs comprehensive Reddit user and subreddit validation
func (v *Validator) validateRedditSpecific(match string, matchLower string) bool {
	// Reddit user profiles: reddit.com/u/username or reddit.com/user/username
	if strings.Contains(matchLower, "/u/") || strings.Contains(matchLower, "/user/") {
		var username string
		if strings.Contains(matchLower, "/u/") {
			parts := strings.Split(matchLower, "/u/")
			if len(parts) > 1 {
				username = strings.Split(parts[1], "/")[0]
			}
		} else {
			parts := strings.Split(matchLower, "/user/")
			if len(parts) > 1 {
				username = strings.Split(parts[1], "/")[0]
			}
		}

		if username == "" {
			return false
		}

		// Reddit usernames: 3-20 characters, alphanumeric, hyphens, underscores
		if len(username) < 3 || len(username) > 20 {
			return false
		}
		return reAlnumUnderscoreDash.MatchString(username) &&
			!strings.HasPrefix(username, "-") && !strings.HasSuffix(username, "-")
	}

	// Reddit subreddits: reddit.com/r/subredditname
	if strings.Contains(matchLower, "/r/") {
		parts := strings.Split(matchLower, "/r/")
		if len(parts) > 1 {
			subreddit := strings.Split(parts[1], "/")[0]
			// Subreddit names: 2-21 characters, alphanumeric, underscores
			if len(subreddit) < 2 || len(subreddit) > 21 {
				return false
			}
			return reAlnumUnderscore.MatchString(subreddit)
		}
		return false
	}

	return true
}

// validatePatternSpecificity checks if the pattern is specific enough to avoid false positives
func (v *Validator) validatePatternSpecificity(match string, platform string) bool {
	matchLower := strings.ToLower(match)

	// Check for overly generic patterns
	if len(match) < 10 && !strings.HasPrefix(match, "@") {
		return false // Too short to be specific
	}

	// Platform-specific specificity checks
	switch platform {
	case "linkedin", "linkedin_patterns":
		return strings.Contains(matchLower, "linkedin.com") &&
			(strings.Contains(matchLower, "/in/") || strings.Contains(matchLower, "/company/"))

	case "twitter", "twitter_patterns":
		if strings.HasPrefix(match, "@") {
			return len(match) > 2 // @x is too short
		}
		return strings.Contains(matchLower, "twitter.com") || strings.Contains(matchLower, "x.com")

	case "github", "github_patterns":
		return strings.Contains(matchLower, "github.com") || strings.Contains(matchLower, "github.io")

	default:
		return true // Generic specificity check passes
	}
}

// validateReasonableLength checks if the match has a reasonable length
func (v *Validator) validateReasonableLength(match string, platform string) bool {
	// Platform-specific length validation
	switch platform {
	case "linkedin", "linkedin_patterns":
		// LinkedIn URLs can be longer due to profile paths
		return len(match) >= 10 && len(match) <= 300
	case "twitter", "twitter_patterns":
		if strings.HasPrefix(match, "@") {
			// Twitter handles: 1-15 characters plus @
			return len(match) >= 2 && len(match) <= 16
		}
		// Twitter URLs
		return len(match) >= 15 && len(match) <= 150
	case "github", "github_patterns":
		// GitHub URLs can include repository paths
		return len(match) >= 10 && len(match) <= 250
	case "facebook", "facebook_patterns":
		// Facebook URLs vary in length
		return len(match) >= 10 && len(match) <= 200
	case "instagram", "instagram_patterns":
		// Instagram URLs are typically shorter
		return len(match) >= 10 && len(match) <= 150
	case "youtube", "youtube_patterns":
		// YouTube URLs can be long with channel IDs
		return len(match) >= 15 && len(match) <= 300
	case "tiktok", "tiktok_patterns":
		// TikTok URLs are typically shorter
		return len(match) >= 10 && len(match) <= 150
	default:
		// General length bounds
		return len(match) >= 5 && len(match) <= 200
	}
}

// getPlatformConfidenceBonus returns a platform-specific confidence bonus
func (v *Validator) getPlatformConfidenceBonus(platform string) float64 {
	// Different platforms have different reliability indicators
	switch platform {
	case "linkedin", "linkedin_patterns":
		return 5.0 // LinkedIn URLs are typically more structured
	case "github", "github_patterns":
		return 5.0 // GitHub URLs are well-structured
	case "twitter", "twitter_patterns":
		return 3.0 // Twitter handles can be ambiguous
	case "facebook", "facebook_patterns":
		return 4.0 // Facebook URLs are fairly structured
	case "instagram", "instagram_patterns":
		return 4.0 // Instagram URLs are structured
	case "youtube", "youtube_patterns":
		return 4.0 // YouTube URLs are structured
	case "tiktok", "tiktok_patterns":
		return 3.0 // TikTok URLs can vary
	default:
		return 2.0 // Generic platform bonus
	}
}

// validateDomain validates the domain portion of URLs for the specific platform
func (v *Validator) validateDomain(match string, platform string) bool {
	if !strings.Contains(match, "://") {
		// Not a URL, skip domain validation
		return true
	}

	matchLower := strings.ToLower(match)

	switch platform {
	case "linkedin", "linkedin_patterns":
		return strings.Contains(matchLower, "linkedin.com")
	case "twitter", "twitter_patterns":
		return strings.Contains(matchLower, "twitter.com") || strings.Contains(matchLower, "x.com")
	case "github", "github_patterns":
		return strings.Contains(matchLower, "github.com") || strings.Contains(matchLower, "github.io")
	case "facebook", "facebook_patterns":
		return strings.Contains(matchLower, "facebook.com") || strings.Contains(matchLower, "fb.com")
	case "instagram", "instagram_patterns":
		return strings.Contains(matchLower, "instagram.com") || strings.Contains(matchLower, "instagr.am")
	case "youtube", "youtube_patterns":
		return strings.Contains(matchLower, "youtube.com") || strings.Contains(matchLower, "youtu.be")
	case "tiktok", "tiktok_patterns":
		return strings.Contains(matchLower, "tiktok.com")
	case "discord", "discord_patterns":
		return strings.Contains(matchLower, "discord.gg") || strings.Contains(matchLower, "discord.com")
	case "reddit", "reddit_patterns":
		return strings.Contains(matchLower, "reddit.com")
	default:
		return true // Generic validation passes
	}
}

// validateCharacterSet validates that the match contains only valid characters for the platform
func (v *Validator) validateCharacterSet(match string, platform string) bool {
	// Extract the relevant part for character validation
	username := v.extractUsername(match, platform)
	if username == "" {
		// If we can't extract username, validate the whole match
		username = match
	}

	switch platform {
	case "linkedin", "linkedin_patterns":
		// LinkedIn: alphanumeric, hyphens, underscores, dots
		return reAlnumDotUnderscoreDash.MatchString(username) ||
			strings.Contains(match, "://") // URLs get different validation
	case "twitter", "twitter_patterns":
		if strings.HasPrefix(match, "@") {
			// Twitter handles: alphanumeric and underscores only
			return reAlnumUnderscore.MatchString(username)
		}
		return true // URLs get different validation
	case "github", "github_patterns":
		// GitHub: alphanumeric and hyphens, cannot start/end with hyphen
		if strings.Contains(match, "://") {
			return true // URLs get different validation
		}
		return reAlnumInnerDash.MatchString(username)
	case "facebook", "facebook_patterns":
		// Facebook: alphanumeric, dots, underscores
		return reAlnumDotUnderscore.MatchString(username) ||
			strings.Contains(match, "://") // URLs get different validation
	case "instagram", "instagram_patterns":
		// Instagram: alphanumeric, dots, underscores
		return reAlnumUnderscoreDot.MatchString(username) ||
			strings.Contains(match, "://") // URLs get different validation
	case "youtube", "youtube_patterns":
		// YouTube: alphanumeric, hyphens, underscores
		return reAlnumUnderscoreDash.MatchString(username) ||
			strings.Contains(match, "://") // URLs get different validation
	case "tiktok", "tiktok_patterns":
		// TikTok: alphanumeric, dots, underscores
		return reAlnumUnderscoreDot.MatchString(username) ||
			strings.Contains(match, "://") // URLs get different validation
	default:
		// Generic character validation
		return reAlnumDotUnderscoreDash.MatchString(username) ||
			strings.Contains(match, "://") // URLs get different validation
	}
}

// validatePathStructure validates the URL path structure for the specific platform
func (v *Validator) validatePathStructure(match string, platform string) bool {
	if !strings.Contains(match, "://") {
		// Not a URL, skip path validation
		return true
	}

	matchLower := strings.ToLower(match)

	switch platform {
	case "linkedin", "linkedin_patterns":
		// LinkedIn requires specific path structures
		return strings.Contains(matchLower, "/in/") ||
			strings.Contains(matchLower, "/company/") ||
			strings.Contains(matchLower, "/pub/") ||
			strings.Contains(matchLower, "/school/")
	case "twitter", "twitter_patterns":
		// Twitter URLs should have username after domain
		parts := strings.Split(matchLower, "/")
		return len(parts) >= 4 && parts[3] != "" // domain/username
	case "github", "github_patterns":
		// GitHub URLs should have username (and optionally repo)
		if strings.Contains(matchLower, "github.com/") {
			parts := strings.Split(matchLower, "github.com/")
			if len(parts) > 1 {
				pathParts := strings.Split(parts[1], "/")
				return len(pathParts) >= 1 && pathParts[0] != ""
			}
		}
		return strings.Contains(matchLower, "github.io") // GitHub Pages
	case "facebook", "facebook_patterns":
		// Facebook URLs should have username or profile ID
		return !strings.HasSuffix(matchLower, "facebook.com/") &&
			!strings.HasSuffix(matchLower, "fb.com/")
	case "instagram", "instagram_patterns":
		// Instagram URLs should have username
		return !strings.HasSuffix(matchLower, "instagram.com/") &&
			!strings.HasSuffix(matchLower, "instagr.am/")
	case "youtube", "youtube_patterns":
		// YouTube URLs should have proper channel structure
		return strings.Contains(matchLower, "/user/") ||
			strings.Contains(matchLower, "/c/") ||
			strings.Contains(matchLower, "/channel/") ||
			strings.Contains(matchLower, "/@")
	case "tiktok", "tiktok_patterns":
		// TikTok URLs should have username or short URL
		return strings.Contains(matchLower, "/@") ||
			strings.Contains(matchLower, "/t/")
	default:
		return true // Generic validation passes
	}
}

// validateNotFalsePositive checks for common false positive patterns
// Implements comprehensive false positive prevention including:
// - Negative keyword filtering for test data and examples
// - Placeholder URL detection and exclusion
// - Context-based false positive detection (code comments, documentation)
// - Pattern specificity checks to avoid overly broad matches
// - Allowlist pattern support for excluding known false positives
func (v *Validator) validateNotFalsePositive(match string, platform string) bool {
	// 1. Check allowlist patterns first - if match is allowlisted, exclude it
	if v.isAllowlistedMatch(match) {
		return false
	}

	// 2. Negative keyword filtering to exclude test data and examples
	if v.containsNegativeKeywords(match) {
		return false
	}

	// 3. Detect and exclude placeholder URLs
	if v.isPlaceholderURL(match) {
		return false
	}

	// 4. Context-based false positive detection (code comments, documentation)
	if v.isCodeOrDocumentationContext(match) {
		return false
	}

	// 5. Pattern specificity checks to avoid overly broad matches
	if v.isOverlyBroadMatch(match, platform) {
		return false
	}

	return true
}

// allowlistedSpans returns the byte ranges of the line an operator has listed as noise, or nil
// when no allowlist is configured (the default — SOCIAL_MEDIA ships none).
//
// Spans rather than value comparison, because the two are not the same shape. An allowlist
// entry like `twitter\.com/companybrand` matches a SUBSTRING of the reported value
// "https://twitter.com/companybrand", so the allowlist span sits inside the match span; while
// an overlapping pattern from another platform can report "@companybrand", a fragment whose
// span sits inside the allowlist span. Vetoing on OVERLAP covers both directions, and covers
// nothing else: a second profile elsewhere on the same line does not overlap and is untouched.
//
// This is what makes the veto actually exclude the value the operator named. Measured before:
// allowlisting a YouTube channel URL still reported "@brandchannel" at HIGH 100, because
// twitter's bare-handle pattern claimed a fragment of the same URL under a different name.
func (v *Validator) allowlistedSpans(line string) [][]int {
	if len(v.compiledAllowlistPatterns) == 0 {
		return nil
	}
	var spans [][]int
	for _, pattern := range v.compiledAllowlistPatterns {
		spans = append(spans, pattern.FindAllStringIndex(line, -1)...)
	}
	return spans
}

// overlapsAllowlistedSpan reports whether [start,end) intersects any allowlisted span.
func overlapsAllowlistedSpan(spans [][]int, start, end int) bool {
	for _, s := range spans {
		if start < s[1] && s[0] < end {
			return true
		}
	}
	return false
}

// isAllowlistedMatch checks if the match should be excluded based on allowlist patterns
func (v *Validator) isAllowlistedMatch(match string) bool {
	for _, pattern := range v.compiledAllowlistPatterns {
		if pattern.MatchString(match) {
			return true
		}
	}
	return false
}

// containsNegativeKeywords checks for negative keywords that indicate test data or examples
func (v *Validator) containsNegativeKeywords(match string) bool {
	matchLower := strings.ToLower(match)

	// Enhanced test/example patterns - using more precise matching
	// Check for exact matches or word boundaries for generic terms
	genericNegativeWords := []string{
		"test", "testing", "example", "demo", "sample", "mock", "fake", "dummy",
		"placeholder", "template", "boilerplate", "skeleton", "stub",
		"dev", "development", "staging", "localhost", "sandbox", "beta", "alpha", "preview", "canary",
		"docs", "documentation", "readme", "guide", "tutorial", "howto",
		"manual", "reference", "spec", "specification", "code", "source",
	}

	// Check for generic negative words with word boundaries
	for _, word := range genericNegativeWords {
		// Use word boundary matching to avoid false positives
		// Match if the word appears as a standalone word or at word boundaries
		if matchLower == word ||
			strings.HasPrefix(matchLower, word+"_") || strings.HasPrefix(matchLower, word+"-") ||
			strings.HasSuffix(matchLower, "_"+word) || strings.HasSuffix(matchLower, "-"+word) ||
			strings.Contains(matchLower, "_"+word+"_") || strings.Contains(matchLower, "-"+word+"-") ||
			strings.Contains(matchLower, "/"+word+"/") || strings.Contains(matchLower, "/"+word) ||
			strings.HasSuffix(matchLower, "/"+word) {
			return true
		}
	}

	// Check for specific problematic patterns that should always be excluded
	alwaysNegativePatterns := []string{
		// IP addresses and localhost
		"127.0.0.1", "0.0.0.0", "localhost.com", "127-0-0-1.com",
		// Generic domains
		"example.com", "example.org", "example.net", "test.com", "demo.com",
		"sample.com", "placeholder.com", "dummy.com", "fake.com",
		// Specific example patterns
		"github.com/example", "gitlab.com/example", "bitbucket.org/example", "git.example.com",
		// Generic usernames that are clearly placeholders
		"username", "your-username", "your_username", "yourusername",
	}

	for _, pattern := range alwaysNegativePatterns {
		if strings.Contains(matchLower, pattern) {
			return true
		}
	}

	// Check for exact placeholder usernames (to avoid false positives like "realuser123")
	exactPlaceholderUsernames := []string{
		"user123", "testuser", "sampleuser", "demouser", "exampleuser",
		"user", "test", "example", "demo", "sample",
	}

	// Extract potential username from the match for exact comparison
	username := v.extractUsername(matchLower, "generic")
	if username != "" {
		for _, placeholder := range exactPlaceholderUsernames {
			if username == placeholder {
				return true
			}
		}
	}

	// Check configured negative keywords
	for _, keyword := range v.negativeKeywords {
		if strings.Contains(matchLower, strings.ToLower(keyword)) {
			return true
		}
	}

	return false
}

// isPlaceholderURL detects and excludes placeholder URLs
func (v *Validator) isPlaceholderURL(match string) bool {
	matchLower := strings.ToLower(match)

	// Placeholder URL patterns
	placeholderPatterns := []string{
		// Generic placeholder formats
		"https://example.com/", "http://example.com/",
		"https://www.example.com/", "http://www.example.com/",
		"https://your-domain.com/", "http://your-domain.com/",
		"https://yourdomain.com/", "http://yourdomain.com/",
		// Platform-specific placeholder patterns
		"https://facebook.com/your-profile", "https://twitter.com/your-handle",
		"https://instagram.com/your-username", "https://linkedin.com/in/your-name",
		"https://github.com/your-username", "https://youtube.com/your-channel",
		// Bracketed placeholders
		"[username]", "[your-username]", "[profile-name]", "[handle]",
		"{username}", "{your-username}", "{profile-name}", "{handle}",
		"<username>", "<your-username>", "<profile-name>", "<handle>",
		// Variable-style placeholders
		"$username", "$user", "${username}", "${user}",
		"{{username}}", "{{user}}", "{{profile}}",
		// Documentation-style placeholders
		"username_here", "your_username_here", "insert_username",
		"replace_with_username", "add_your_username",
	}

	for _, pattern := range placeholderPatterns {
		if strings.Contains(matchLower, pattern) {
			return true
		}
	}

	// Check for generic placeholder patterns with regex-like detection
	for _, re := range placeholderRegexps {
		if re.MatchString(match) {
			return true
		}
	}

	return false
}

// isCodeOrDocumentationContext detects matches in code comments or documentation
func (v *Validator) isCodeOrDocumentationContext(match string) bool {
	matchLower := strings.ToLower(match)

	// Code comment indicators - be more specific to avoid false positives
	commentPatterns := []string{
		// Single-line comments (must be at start or after space)
		"// ", "# ", "-- ", "rem ", "; ", "% ",
		// Multi-line comments
		"/*", "*/", "<!--", "-->", "\"\"\"", "'''",
		// Documentation formats
		"@param", "@return", "@example", "@see", "@link",
		"@author", "@since", "@version", "@deprecated",
		// Markdown/documentation
		"```", "~~~", "**", "__", "##", "###",
		"[link]", "](http",
	}

	for _, pattern := range commentPatterns {
		if strings.Contains(matchLower, pattern) {
			return true
		}
	}

	// Check for code file extensions, but be more specific
	// Only flag if the extension appears at the end or followed by non-alphanumeric
	codeExtensions := []string{
		".js", ".ts", ".py", ".go", ".java", ".cpp", ".c", ".h",
		".php", ".rb", ".rs", ".swift", ".kt", ".scala",
		".yml", ".yaml", ".json", ".xml", ".ini", ".cfg", ".conf",
		".toml", ".properties", ".env",
	}

	for _, ext := range codeExtensions {
		// Only match if the extension is at the end or followed by non-alphanumeric
		if strings.HasSuffix(matchLower, ext) ||
			strings.Contains(matchLower, ext+" ") ||
			strings.Contains(matchLower, ext+":") ||
			strings.Contains(matchLower, ext+"\t") ||
			strings.Contains(matchLower, ext+"\n") {
			return true
		}
	}

	// Special handling for single backticks - only flag if they appear to be code formatting
	if strings.Contains(match, "`") && (strings.Count(match, "`") >= 2 ||
		strings.Contains(matchLower, "`http") || strings.Contains(matchLower, "http`")) {
		return true
	}

	// Check for documentation-specific patterns
	docIndicators := []string{
		"readme", "changelog", "license", "contributing", "code_of_conduct",
		"documentation", "docs/", "doc/", "manual", "guide", "tutorial",
		"api-reference", "reference", "specification", "spec",
	}
	for _, indicator := range docIndicators {
		if strings.Contains(matchLower, indicator) {
			return true
		}
	}

	return false
}

// isOverlyBroadMatch implements pattern specificity checks to avoid overly broad matches
func (v *Validator) isOverlyBroadMatch(match string, platform string) bool {
	matchLower := strings.ToLower(match)

	// Check for overly generic patterns that are too broad
	genericPatterns := []string{
		// Too short to be meaningful
		"a", "an", "the", "is", "at", "in", "on", "to", "of", "for",
		"and", "or", "but", "not", "with", "by", "from", "as",
		// Single characters or very short strings
		"x", "y", "z", "1", "2", "3", "4", "5", "6", "7", "8", "9", "0",
		// Common words that might appear in URLs but aren't social media handles
		"www", "http", "https", "com", "org", "net", "edu", "gov",
		"index", "home", "main", "page", "site", "web", "blog",
		// Generic social media terms without specificity
		"profile", "user", "account", "page", "channel", "handle",
		"social", "media", "network", "connect", "follow", "share",
	}

	for _, pattern := range genericPatterns {
		if matchLower == pattern {
			return true
		}
	}

	// Check for matches that are too short to be meaningful social media handles
	if len(strings.TrimSpace(match)) < 3 {
		return true
	}

	// Platform-specific overly broad pattern checks.
	//
	// The key is normalised because every other platform switch in this file spells its cases as
	// `case "instagram", "instagram_patterns":` while the four below carry the bare form only. No
	// shipped config uses the "<platform>_patterns" spelling — config.yaml and examples/ferret.yaml
	// both key platform_patterns bare, so these cases do fire today — but a config using the other
	// form would silently skip them while every other check still applied.
	switch strings.TrimSuffix(strings.ToLower(platform), "_patterns") {
	case "twitter", "x":
		// Twitter handles should not be just numbers or single characters
		if reDigitsOnly.MatchString(match) {
			return true
		}
		if reSingleLetter.MatchString(match) {
			return true
		}
	case "instagram":
		// Instagram usernames should not be just underscores or dots
		if reOnlyUnderscoreDot.MatchString(match) {
			return true
		}
	case "linkedin":
		// LinkedIn profiles should not be just numbers
		if reDigitsOnly.MatchString(match) {
			return true
		}
	case "github":
		// GitHub usernames should not be reserved words
		reservedGitHubNames := []string{
			"admin", "api", "blog", "help", "support", "security",
			"about", "contact", "legal", "privacy", "terms",
		}
		for _, reserved := range reservedGitHubNames {
			if matchLower == reserved {
				return true
			}
		}
	}

	// Check for matches that contain only special characters
	if reNoAlnum.MatchString(match) {
		return true
	}

	// Check for matches that are likely file paths or technical identifiers
	// Note: We exclude "/" from this check since it's common in URLs
	technicalPatterns := []string{
		"\\", ";", "|", "&", "=", "?", "%", "+",
		"../", "./", "~/", "c:", "d:", "usr/", "var/", "tmp/",
	}
	for _, pattern := range technicalPatterns {
		if strings.Contains(matchLower, pattern) {
			return true
		}
	}

	// Special check for file paths (but not URLs)
	// Only flag as technical if it looks like a file path and not a URL
	if strings.Contains(matchLower, "/") && !strings.Contains(matchLower, "http") && !strings.Contains(matchLower, "://") {
		// Check if it looks like a file path
		if strings.Contains(matchLower, "../") || strings.Contains(matchLower, "./") ||
			strings.HasPrefix(matchLower, "/") || strings.Contains(matchLower, "usr/") ||
			strings.Contains(matchLower, "var/") || strings.Contains(matchLower, "tmp/") {
			return true
		}
	}

	return false
}

// ensureCaseInsensitive adds the case-insensitive flag (?i) to a regex pattern
// if it doesn't already have case sensitivity flags
func (v *Validator) ensureCaseInsensitive(pattern string) string {
	// Check if pattern already has case sensitivity flags
	// Look for (?i), (?-i), (?s), (?m), etc. at the beginning
	if len(pattern) >= 4 && pattern[0] == '(' && pattern[1] == '?' {
		// Pattern already has flags, don't modify
		return pattern
	}

	// Add case-insensitive flag
	return "(?i)" + pattern
}

// logConfigurationError logs configuration loading errors with comprehensive context, to the debug
// observer (it wrote the same facts to os.Stderr under FERRET_DEBUG before #903).
func (v *Validator) logConfigurationError(errorType string, reason string) {
	// Log through observability system if available
	if v.observer != nil && v.observer.Debug() != nil {
		v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Configuration error: %s - %s", errorType, reason))
		v.observer.Debug().LogDetail("socialmedia", "Social media detection is disabled due to configuration error")
	}

	// Set safe defaults
	v.patternsConfigured = false
	v.logNoSocialMediaPatterns(reason)
}

// logNoSocialMediaPatterns logs, to the debug observer, why no social media pattern is active.
// Implements configuration status tracking and logging similar to intellectual property validator.
//
// It used to write to os.Stderr as well: [INFO] lines under FERRET_DEBUG, and for "all configured
// social media patterns are invalid" an unconditional "Warning: Social media detection disabled: …"
// that named neither the pattern nor the error and bypassed pkg/scan's LogWriter (#903). Each invalid
// pattern is now a config warning of its own, with its path and RE2's error, which the caller prints;
// the detail below stays on the debug channel.
func (v *Validator) logNoSocialMediaPatterns(reason string) {
	message := "Social media detection disabled: " + reason + ". Configure 'validators.social_media.platform_patterns' to enable social media detection."

	// Log to debug observer for detailed logging
	if v.observer != nil && v.observer.Debug() != nil {
		v.observer.Debug().LogDetail("socialmedia", message)
	}

	// Continue with existing detailed guidance logging
	if v.observer != nil && v.observer.Debug() != nil {

		// Point at the example instead of carrying a second copy of it (#1226). `--help SOCIAL_MEDIA`
		// prints one that help_config_block_test.go loads and scans with. The copy that stood here keyed
		// each list linkedin_patterns, twitter_patterns, ... under platform_patterns: that loads, but
		// platform_keywords is keyed by the bare name, so no platform keyword ever applied to a match
		// ("Sample repository code commit:" before a GitHub URL: MEDIUM 87 against HIGH 100 under
		// github), and its instagram and tiktok patterns required a trailing slash. Its two keyword
		// lists, copied, would also have replaced the built-in lists with three words each.
		guidance := "Run 'ferret-scan --help SOCIAL_MEDIA' for an example configuration, and " +
			"'ferret-scan --check-config --config <file>' to see whether each value in a file takes effect."
		v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Configuration guidance for social media patterns:\n%s", guidance))
	}
}

// Pattern compilation cache for performance optimization
var (
	patternCache = make(map[string]*regexp.Regexp)
	cacheMutex   sync.RWMutex
)

// compilePlatformPatterns compiles the platform-specific patterns into regex objects
// with defensive validation, error handling, and performance optimizations
func (v *Validator) compilePlatformPatterns() {
	// Handle empty pattern maps gracefully
	if len(v.platformPatterns) == 0 {
		v.compiledPatterns = make(map[string][]*regexp.Regexp)
		v.rebuildSortedPlatforms()
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", "No social media patterns to compile - empty pattern map")
		}
		return
	}

	// Initialize compiled patterns map with pre-allocated capacity
	v.compiledPatterns = make(map[string][]*regexp.Regexp, len(v.platformPatterns))
	totalCompiled := 0
	totalFailed := 0
	cacheHits := 0

	// Process each platform's patterns with optimized compilation
	for platform, patterns := range v.platformPatterns {
		if len(patterns) == 0 {
			// Skip platforms with no patterns
			continue
		}

		// Pre-allocate slice with exact capacity for better memory efficiency
		compiledPlatformPatterns := make([]*regexp.Regexp, 0, len(patterns))
		compiledCount := 0
		failedCount := 0

		// Batch process patterns for better performance
		for i, pattern := range patterns {
			// Skip empty patterns gracefully
			if pattern == "" {
				failedCount++
				totalFailed++
				if v.observer != nil && v.observer.Debug() != nil {
					v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Skipping empty %s pattern at index %d", platform, i+1))
				}
				continue
			}

			// Check pattern cache first for performance optimization
			cacheMutex.RLock()
			if cachedRegex, exists := patternCache[pattern]; exists {
				compiledPlatformPatterns = append(compiledPlatformPatterns, cachedRegex)
				compiledCount++
				totalCompiled++
				cacheHits++
				cacheMutex.RUnlock()
				continue
			}
			cacheMutex.RUnlock()

			// Compile pattern with optimizations
			regex, err := v.compileOptimizedPattern(pattern)
			if err != nil {
				// Skip patterns that fail to compile rather than crashing
				failedCount++
				totalFailed++

				// Log compilation errors for debugging with enhanced context
				if v.observer != nil && v.observer.Debug() != nil {
					v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Failed to compile %s pattern %d: '%s' - Error: %v", platform, i+1, pattern, err))
					// Provide additional context about the error type
					if strings.Contains(err.Error(), "invalid") {
						v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("%s pattern %d contains invalid regex syntax - check for unescaped special characters", platform, i+1))
					}
				}
				continue
			}

			// Successfully compiled pattern - cache it for future use
			cacheMutex.Lock()
			patternCache[pattern] = regex
			cacheMutex.Unlock()

			compiledPlatformPatterns = append(compiledPlatformPatterns, regex)
			compiledCount++
			totalCompiled++
		}

		// Store compiled patterns for this platform if any were successful
		if len(compiledPlatformPatterns) > 0 {
			v.compiledPatterns[platform] = compiledPlatformPatterns
		}

		// Log platform-specific compilation summary in debug mode
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Platform %s pattern compilation: %d successful, %d failed", platform, compiledCount, failedCount))
			if compiledCount > 0 {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Successfully compiled %d regex patterns for platform %s", compiledCount, platform))
			}
		}
	}

	// Log overall compilation summary in debug mode
	if v.observer != nil && v.observer.Debug() != nil {
		v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Social media pattern compilation complete: %d total successful, %d total failed across %d platforms", totalCompiled, totalFailed, len(v.compiledPatterns)))
		if totalCompiled > 0 {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Successfully compiled patterns for platforms: %v", v.getPlatformNames(v.compiledPatterns)))
		}
	}

	// Log performance metrics for pattern compilation
	if v.observer != nil && v.observer.Debug() != nil {
		v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Pattern compilation performance: %d cache hits, %d new compilations", cacheHits, totalCompiled-cacheHits))
	}

	// If all patterns failed to compile, log it (debug observer only: Configure has already
	// recorded each pattern RE2 rejected as a config warning, and nothing here writes to os.Stderr)
	if totalCompiled == 0 && len(v.platformPatterns) > 0 {
		v.logNoSocialMediaPatterns("all social media patterns failed to compile during regex compilation")
	}

	// compiledPatterns is now final for this configuration, so fix the iteration order
	// identifyPlatform will use. Done here rather than lazily on first match: this is the
	// only write, and it happens before any scanning goroutine reads it.
	v.rebuildSortedPlatforms()
}

// compileOptimizedPattern compiles a regex pattern with performance optimizations
func (v *Validator) compileOptimizedPattern(pattern string) (*regexp.Regexp, error) {
	// Pre-validate pattern for common issues to fail fast
	if strings.Contains(pattern, "(?P<") {
		// Named capture groups can be slower - warn but allow
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Pattern contains named capture group which may impact performance: %s", pattern))
		}
	}

	// Check for potentially expensive patterns
	if strings.Contains(pattern, ".*.*") || strings.Contains(pattern, ".+.+") {
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Pattern contains potentially expensive nested quantifiers: %s", pattern))
		}
	}

	// Compile with standard Go regex engine
	regex, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}

	// Optimize by pre-compiling common prefixes if possible
	// This is a placeholder for future optimizations
	return regex, nil
}

// monitorMemoryUsage monitors memory usage during processing
func (v *Validator) monitorMemoryUsage(operation string, metadata map[string]any) {
	// This is a placeholder for memory monitoring
	// In a production environment, this could integrate with runtime.MemStats
	// or other memory profiling tools

	if v.observer != nil && v.observer.Debug() != nil {
		v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Memory monitoring: %s", operation))

		// Log metadata if provided
		for key, value := range metadata {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("  %s: %v", key, value))
		}
	}
}

// compileAllowlistPatterns compiles the allowlist patterns into regex objects
// for false positive prevention
func (v *Validator) compileAllowlistPatterns() {
	// Handle empty allowlist patterns gracefully
	if len(v.allowlistPatterns) == 0 {
		v.compiledAllowlistPatterns = []*regexp.Regexp{}
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", "No allowlist patterns to compile - empty pattern list")
		}
		return
	}

	// Pre-allocate slice with exact capacity for better memory efficiency
	v.compiledAllowlistPatterns = make([]*regexp.Regexp, 0, len(v.allowlistPatterns))
	compiledCount := 0
	failedCount := 0

	for i, pattern := range v.allowlistPatterns {
		// Skip empty patterns gracefully
		if pattern == "" {
			failedCount++
			if v.observer != nil && v.observer.Debug() != nil {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Skipping empty allowlist pattern at index %d", i+1))
			}
			continue
		}

		// Add case-insensitive flag if not already present
		processedPattern := v.ensureCaseInsensitive(pattern)

		// Add error handling for pattern compilation failures
		regex, err := regexp.Compile(processedPattern)
		if err != nil {
			// Skip patterns that fail to compile rather than crashing
			failedCount++

			// Log compilation errors for debugging
			if v.observer != nil && v.observer.Debug() != nil {
				v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Failed to compile allowlist pattern %d: '%s' - Error: %v", i+1, pattern, err))
			}
			continue
		}

		// Successfully compiled pattern
		v.compiledAllowlistPatterns = append(v.compiledAllowlistPatterns, regex)
		compiledCount++
	}

	// Log compilation summary
	if v.observer != nil && v.observer.Debug() != nil {
		v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Allowlist pattern compilation: %d successful, %d failed", compiledCount, failedCount))
		if compiledCount > 0 {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Successfully compiled %d allowlist regex patterns", compiledCount))
		}
	}
}

// detectPatternsByLine detects social media patterns and groups matches by line number
// with platform categorization, metadata tagging, and batch processing optimizations
func (v *Validator) detectPatternsByLine(ctx stdctx.Context, content string, originalPath string) map[int][]detector.Match {
	lineMatches := make(map[int][]detector.Match)

	// If no patterns are configured, return empty results
	if len(v.compiledPatterns) == 0 {
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia", "No compiled patterns available for social media detection")
		}
		return lineMatches
	}

	// Optimize for large files by using batch processing
	contentLength := len(content)
	useBatchProcessing := contentLength > 1024*1024 // 1MB threshold

	if useBatchProcessing {
		return v.detectPatternsByLineBatch(ctx, content, originalPath)
	}

	// Hoisted once per document; see bare_handle_ceiling.go for why it is document-scoped.
	docCorroborated := documentHasSocialCorroboration(content)

	// Split content into lines for processing
	lines := strings.Split(content, "\n")

	// Pre-allocate context extractor for reuse
	contextExtractor := detector.NewContextExtractor()

	// Process each line for social media patterns with optimizations
	for lineNum, line := range lines {
		// Cooperative cancellation (v2 Phase 3): stop promptly on deadline/cancel,
		// returning the per-line matches gathered so far.
		if execguard.LineLoopCancelled(ctx, lineNum) {
			return lineMatches
		}
		// Skip empty lines early
		if len(strings.TrimSpace(line)) == 0 {
			continue
		}

		// Batch process all patterns for this line to reduce overhead
		lineMatches[lineNum] = v.processLineForAllPatterns(line, lineNum, originalPath, contextExtractor, docCorroborated)
	}

	return lineMatches
}

// detectPatternsByLineBatch processes large files using batch processing for better performance
func (v *Validator) detectPatternsByLineBatch(ctx stdctx.Context, content string, originalPath string) map[int][]detector.Match {
	// Hoisted once per document, as in detectPatternsByLine; this is the large-file path and
	// must not diverge from it — a flag computed in one and not the other is how two paths drift.
	docCorroborated := documentHasSocialCorroboration(content)
	lineMatches := make(map[int][]detector.Match)

	// Split content into lines
	lines := strings.Split(content, "\n")

	// Process in batches to reduce memory pressure
	batchSize := 1000 // Process 1000 lines at a time
	contextExtractor := detector.NewContextExtractor()

	for i := 0; i < len(lines); i += batchSize {
		end := min(i+batchSize, len(lines))

		// Process batch
		for lineNum := i; lineNum < end; lineNum++ {
			// Cooperative cancellation (v2 Phase 3): stop promptly on
			// deadline/cancel, returning the per-line matches gathered so far.
			if execguard.LineLoopCancelled(ctx, lineNum) {
				return lineMatches
			}
			line := lines[lineNum]

			// Skip empty lines early
			if len(strings.TrimSpace(line)) == 0 {
				continue
			}

			// Process line with all patterns
			matches := v.processLineForAllPatterns(line, lineNum, originalPath, contextExtractor, docCorroborated)
			if len(matches) > 0 {
				lineMatches[lineNum] = matches
			}
		}

		// Log progress for very large files
		if v.observer != nil && v.observer.Debug() != nil && len(lines) > 10000 {
			progress := float64(end) / float64(len(lines)) * 100
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Batch processing progress: %.1f%% (%d/%d lines)", progress, end, len(lines)))
		}
	}

	return lineMatches
}

// processLineForAllPatterns efficiently processes a single line against all patterns
func (v *Validator) processLineForAllPatterns(line string, lineNum int, originalPath string, contextExtractor *detector.ContextExtractor, docCorroborated bool) []detector.Match {
	// Each match is kept with the byte offset it was found at, so the returned
	// slice can be put into a stable, content-independent order below. The outer
	// loop ranges over v.compiledPatterns, which is a map, so the order matches
	// are discovered in is randomized run to run. That randomness used to leak
	// all the way to the output: the downstream clustering is greedy first-wins
	// over this slice, so a different discovery order produced a different
	// cluster partition and therefore a different number of collapsed rows —
	// the same file reported 14–21 findings across runs of one binary.
	type offsetMatch struct {
		offset, end  int
		platform     string
		patternIndex int
		match        detector.Match
	}
	var found []offsetMatch

	// Precompute the line-global lowercase form ONCE per line. analyzeContext...
	// previously recomputed strings.ToLower(line) for every keyword of every
	// match, which on a long packed line is O(matches × keywords × lineLen).
	lineLower := strings.ToLower(line)

	// Byte ranges the operator has listed as noise, computed once per line. nil unless an
	// allowlist is configured, so the default path pays nothing.
	allowSpans := v.allowlistedSpans(line)

	// Check each platform's patterns
	for platform, patterns := range v.compiledPatterns {
		for patternIndex, regex := range patterns {
			// Find all match spans for this pattern on this line. Using
			// FindAllStringIndex gives each match's byte offset directly, so we
			// no longer rescan the line with strings.Index(line, match) per match
			// (which was O(matches × lineLen)). It also fixes the latent bug
			// where strings.Index returns the FIRST occurrence of a repeated
			// token rather than this specific one.
			locs := regex.FindAllStringIndex(line, -1)

			for _, loc := range locs {
				match := line[loc[0]:loc[1]]
				// Skip empty matches
				if len(strings.TrimSpace(match)) == 0 {
					continue
				}

				// A match that begins in the middle of a longer host name ("x.com/resources" inside
				// "nginx.com/resources") is the end of another host, not this platform (#1246). RE2 has no
				// look-behind, so a pattern written without a protocol cannot refuse the byte before it.
				if !startsWithURLScheme(match) && kwmatch.StartsInsideHostLabel(line, loc[0]) {
					continue
				}

				// An operator's allowlist entry is an instruction, not a heuristic, so it is a
				// veto here rather than a score adjustment (#429) — for the same measured
				// reason as the reserved paths in processMatchOptimized:
				// validateNotFalsePositive already says "if match is allowlisted, exclude it",
				// but its result is only advisory, the caller turns it into a 30-point
				// penalty, and the cap absorbs it. Before this, an allowlisted URL and an
				// ordinary one were both reported at HIGH 100.
				if overlapsAllowlistedSpan(allowSpans, loc[0], loc[1]) {
					continue
				}

				// A bare "@token" that is language syntax rather than a handle. Vetoed here for the
				// same measured reason as the allowlist directly above: the advisory path is worth 30
				// points and these score 100, so the cap absorbs any penalty. Measured across 4,000
				// real code and documentation files, 1,470 TWITTER findings were essentially all
				// JSON-LD keywords, CSS at-rules and doc-comment tags. See handle_syntax.go for why
				// each rule needs the syntactic POSITION and not just the word.
				if isSyntaxNotAHandle(line, match, originalPath, loc[0], loc[1]) {
					continue
				}

				// Process match with optimized confidence calculation
				processedMatch := v.processMatchOptimized(match, platform, patternIndex, line, lineLower, loc[0], lineNum, originalPath, contextExtractor, docCorroborated)
				if processedMatch != nil {
					// The finding is placed at the bytes this match covers. Without it the column is searched
					// for by text and goes to the first occurrence of that text on the line, so dropping
					// an earlier copy (inside another host, #1246, or inside a longer match, #1227) would
					// hand its column to the later copy that is reported and redaction would mask the
					// dropped one.
					found = append(found, offsetMatch{offset: loc[0], end: loc[1], platform: platform, patternIndex: patternIndex, match: detector.AtLineOffset(*processedMatch, loc[0])})
				}
			}
		}
	}

	found = dropContainedMatches(found, func(m offsetMatch) (string, int, int, int) {
		return m.platform, m.offset, m.end, m.patternIndex
	})

	// Order matches within the line deterministically: left to right by byte
	// offset, then by type and text so two patterns matching at the same offset
	// still resolve to a fixed order regardless of map iteration.
	sort.SliceStable(found, func(i, j int) bool {
		a, b := found[i], found[j]
		if a.offset != b.offset {
			return a.offset < b.offset
		}
		if a.match.Type != b.match.Type {
			return a.match.Type < b.match.Type
		}
		return a.match.Text < b.match.Text
	})

	matches := make([]detector.Match, len(found))
	for i, fm := range found {
		matches[i] = fm.match
	}
	return matches
}

// processMatchOptimized processes a single match with performance optimizations.
//
// matchOffset is the byte offset of this match within line (known from
// FindAllStringIndex), which removes the per-match strings.Index(line, match)
// rescan and pins the context window to this specific occurrence. lineLower is
// the line lowercased once per line, reused for keyword context analysis.
func (v *Validator) processMatchOptimized(match, platform string, patternIndex int, line, lineLower string, matchOffset int, lineNum int, originalPath string, contextExtractor *detector.ContextExtractor, docCorroborated bool) *detector.Match {
	// Filter out false positives from email addresses
	if v.isPartOfEmailAddress(match, line) {
		return nil
	}

	// Filter out other common false positive patterns
	if v.isFalsePositiveHandle(match, line, matchOffset) {
		return nil
	}

	// A URL addressing one of the platform's own system pages is refused outright. It has to be a
	// veto and not a score adjustment: confidence is capped at 100 while the raw total for these
	// URLs reaches 134, so validateNotFalsePositive's 30-point penalty is absorbed by the cap and
	// the finding still lands at HIGH 100. See reserved_paths.go for the measurement and for why
	// suppressing these cannot suppress a real profile.
	if isReservedPlatformPath(match, platform) {
		return nil
	}

	// Score against the platform whose pattern actually produced this match, rather than
	// letting CalculateConfidence re-derive it (#390).
	confidence, checks := v.calculateConfidenceForPlatform(match, platform)

	// Build context from the in-memory line. The previous code called
	// contextExtractor.ExtractContext, which re-opens and re-reads the file from
	// disk on EVERY match (O(matches) syscalls, and O(matches × file size) of
	// reading in the real pipeline). Its BeforeText/AfterText were then
	// unconditionally overwritten below with the ±50 single-line window, and its
	// FullLine equals the line we already hold — so its output never survived.
	// Constructing the context directly is behavior-identical and removes the
	// per-match file I/O. contextExtractor is retained for interface symmetry.
	_ = contextExtractor
	contextInfo := detector.ContextInfo{
		FullLine: line,
	}

	// Extract the ±50 char context window directly from the known match offset
	// instead of rescanning the line with strings.Index (O(lineLen) per match).
	if matchOffset >= 0 {
		start := max(0, matchOffset-50)
		end := min(len(line), matchOffset+len(match)+50)

		contextInfo.BeforeText = line[start:matchOffset]
		contextInfo.AfterText = line[matchOffset+len(match) : end]
	}

	// Bound the FullLine used for all per-match context analysis on
	// pathologically long lines. Every downstream consumer
	// (analyzeContextWithPlatformLine, analyzeContextWindow,
	// detectKeywordsInContext) lowercases and substring-scans FullLine, which is
	// O(lineLen) per match — quadratic when one huge line holds many matches.
	// Normal lines are far below the cap and are left completely unchanged, so
	// detection behavior is identical for real input.
	lineLowerForCtx := lineLower
	if len(contextInfo.FullLine) > maxContextLineLen {
		lo, hi := contextWindowBounds(len(contextInfo.FullLine), matchOffset, len(match), maxContextLineLen)
		contextInfo.FullLine = contextInfo.FullLine[lo:hi]
		if len(lineLowerForCtx) >= hi {
			lineLowerForCtx = lineLowerForCtx[lo:hi]
		} else {
			lineLowerForCtx = strings.ToLower(contextInfo.FullLine)
		}
	}

	// Analyze context and adjust confidence with platform-specific analysis.
	// Pass the pre-lowered line so the per-keyword "same line" check no longer
	// recomputes strings.ToLower(line) for every keyword.
	contextImpact := v.analyzeContextWithPlatformLine(match, platform, contextInfo, lineLowerForCtx)
	confidence += contextImpact

	// Ensure confidence stays within bounds
	if confidence > 100 {
		confidence = 100
	} else if confidence < 0 {
		confidence = 0
	}

	contextInfo.ConfidenceImpact = contextImpact

	// Skip matches with 0% confidence - they are false positives
	if confidence <= 0 {
		return nil
	}

	// Extract username/handle from the match if possible
	username := v.extractUsername(match, platform)

	// Determine pattern type based on the match content
	patternType := v.determinePatternType(match, platform)

	// Create the match with enhanced platform-specific metadata
	confidenceFactors := v.getConfidenceFactors(match, platform, checks, contextImpact)

	// Convert platform name to display format
	displayType := v.getPlatformDisplayName(platform)

	socialMediaMatch := detector.Match{
		Text:       match,
		LineNumber: lineNum + 1, // 1-based line numbering
		Type:       displayType,
		Confidence: confidence,
		Filename:   originalPath,
		Validator:  "SOCIAL_MEDIA",
		Context:    contextInfo,
		Metadata: map[string]any{
			"platform":           platform,
			"pattern_type":       patternType,
			"username":           username,
			"validation_checks":  checks,
			"context_impact":     contextImpact,
			"source":             "preprocessed_content",
			"original_file":      originalPath,
			"pattern_index":      patternIndex,
			"confidence_factors": confidenceFactors,
			"validation_details": v.getValidationDetails(match, platform, checks),
		},
	}

	// A bare "@token" with nothing around it saying social media may not reach the HIGH band.
	// Declared as a ceiling rather than applied here, so the downstream context adjustment and
	// correlation boost cannot lift it back; see bare_handle_ceiling.go.
	applyBareHandleCeiling(&socialMediaMatch, contextInfo, docCorroborated)

	// Perform enhanced context window analysis (only if needed for performance)
	if confidence > 50 { // Only do expensive analysis for higher confidence matches
		contextAnalysis := v.analyzeContextWindow(contextInfo, platform)

		// Add detailed context analysis to metadata
		socialMediaMatch.Metadata["context_analysis"] = contextAnalysis

		// Add individual keyword arrays for backward compatibility and easy access
		if positiveKeywords, ok := contextAnalysis["positive_keywords"].([]string); ok && len(positiveKeywords) > 0 {
			socialMediaMatch.Metadata["positive_keywords"] = positiveKeywords
		}
		if negativeKeywords, ok := contextAnalysis["negative_keywords"].([]string); ok && len(negativeKeywords) > 0 {
			socialMediaMatch.Metadata["negative_keywords"] = negativeKeywords
		}
		if platformKeywords, ok := contextAnalysis["platform_keywords"].([]string); ok && len(platformKeywords) > 0 {
			socialMediaMatch.Metadata["platform_keywords"] = platformKeywords
		}
	}

	// Log match details in debug mode (only for high-confidence matches to reduce overhead)
	if os.Getenv("FERRET_DEBUG") == "1" && confidence > 70 && v.observer != nil && v.observer.Debug() != nil {
		v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Found %s match [HIDDEN] (len=%d) (confidence: %.1f%%, type: %s, username len=%d)", platform, len(match), confidence, patternType, len(username)))
	}

	return &socialMediaMatch
}

// analyzeContextWithPlatform analyzes the context around a match with platform-specific analysis
// and returns a confidence adjustment following the intellectual property validator's pattern.
//
// This is the interface-facing entry point (used by AnalyzeContext). It derives
// the lowercased line from the context and delegates to the line-aware core.
func (v *Validator) analyzeContextWithPlatform(match string, platform string, context detector.ContextInfo) float64 {
	return v.analyzeContextWithPlatformLine(match, platform, context, strings.ToLower(context.FullLine))
}

// analyzeContextWithPlatformLine is the performance-bounded core of context
// analysis. lineLower is context.FullLine pre-lowered ONCE (so the per-keyword
// "same line" check no longer recomputes strings.ToLower(line) for every
// keyword). The caller is responsible for bounding context.FullLine (and the
// matching lineLower) on pathologically long lines; for normal lines both are
// the full line unchanged, so detection behavior is identical for real input.
func (v *Validator) analyzeContextWithPlatformLine(match string, platform string, context detector.ContextInfo, lineLower string) float64 {
	// Combine all context text for analysis following IP validator pattern.
	// BeforeText/AfterText are already bounded (±50 chars) by the caller.
	var sb strings.Builder
	sb.WriteString(context.BeforeText)
	sb.WriteString(" ")
	sb.WriteString(context.FullLine)
	sb.WriteString(" ")
	sb.WriteString(context.AfterText)
	fullContext := strings.ToLower(sb.String())

	var confidenceImpact float64 = 0

	// Track found keywords for detailed analysis
	var foundPositiveKeywords []string
	var foundNegativeKeywords []string
	var foundPlatformKeywords []string

	// Check for general positive keywords (increase confidence)
	// Following IP validator's pattern with similar confidence adjustments
	for _, keyword := range v.positiveKeywords {
		keywordLower := strings.ToLower(keyword)
		if strings.Contains(fullContext, keywordLower) {
			foundPositiveKeywords = append(foundPositiveKeywords, keyword)

			// Give more weight to keywords that are closer to the match
			// Following IP validator's weighting: 7% same line, 3% surrounding
			if strings.Contains(lineLower, keywordLower) {
				confidenceImpact += 7 // +7% for keywords in the same line
			} else {
				confidenceImpact += 3 // +3% for keywords in surrounding context
			}
		}
	}

	// Check for platform-specific keywords (higher weight than general keywords)
	// This provides enhanced context analysis specific to each social media platform
	if platformKeywords, exists := v.platformKeywords[platform]; exists {
		for _, keyword := range platformKeywords {
			keywordLower := strings.ToLower(keyword)
			if strings.Contains(fullContext, keywordLower) {
				foundPlatformKeywords = append(foundPlatformKeywords, keyword)

				// Platform-specific keywords get higher weight than general keywords
				// This helps distinguish between different social media contexts
				if strings.Contains(lineLower, keywordLower) {
					confidenceImpact += 10 // +10% for platform keywords in the same line
				} else {
					confidenceImpact += 5 // +5% for platform keywords in surrounding context
				}
			}
		}
	}

	// Check for general negative keywords (decrease confidence)
	// Following IP validator's pattern with strong negative impact
	for _, keyword := range v.negativeKeywords {
		keywordLower := strings.ToLower(keyword)
		if strings.Contains(fullContext, keywordLower) {
			foundNegativeKeywords = append(foundNegativeKeywords, keyword)

			// Give more weight to keywords that are closer to the match
			// Following IP validator's pattern: -15% same line, -7% surrounding
			if strings.Contains(lineLower, keywordLower) {
				confidenceImpact -= 15 // -15% for negative keywords in the same line
			} else {
				confidenceImpact -= 7 // -7% for negative keywords in surrounding context
			}
		}
	}

	// Additional context analysis for social media specific patterns
	// Check for URL context indicators
	if strings.Contains(fullContext, "http://") || strings.Contains(fullContext, "https://") {
		confidenceImpact += 2 // Small boost for URL context
	}

	// Check for @ symbol context (handle indicators)
	if strings.Contains(fullContext, "@") && platform == "twitter" {
		confidenceImpact += 3 // Boost for Twitter handle context
	}

	// Check for common false positive indicators
	falsePositiveIndicators := []string{
		"example.com", "test.com", "placeholder", "lorem ipsum",
		"sample data", "dummy", "fake", "not real", "for demonstration",
	}
	for _, indicator := range falsePositiveIndicators {
		if strings.Contains(fullContext, indicator) {
			confidenceImpact -= 20 // Strong penalty for false positive indicators
			break                  // Only apply penalty once
		}
	}

	// Cap the impact to reasonable bounds following IP validator pattern
	// IP validator uses +25% max boost, -50% max reduction
	if confidenceImpact > 25 {
		confidenceImpact = 25 // Maximum +25% boost
	} else if confidenceImpact < -50 {
		confidenceImpact = -50 // Maximum -50% reduction
	}

	// Log detailed context analysis in debug mode
	if v.observer != nil && v.observer.Debug() != nil {
		v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("Context analysis for %s match [HIDDEN] (len=%d): impact=%.1f", platform, len(match), confidenceImpact))
		if len(foundPositiveKeywords) > 0 {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("  Positive keywords found: %v", foundPositiveKeywords))
		}
		if len(foundPlatformKeywords) > 0 {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("  Platform keywords found: %v", foundPlatformKeywords))
		}
		if len(foundNegativeKeywords) > 0 {
			v.observer.Debug().LogDetail("socialmedia", fmt.Sprintf("  Negative keywords found: %v", foundNegativeKeywords))
		}
	}

	return confidenceImpact
}

// AnalyzeContext implements the detector.Validator interface
// This is a wrapper that calls the platform-specific analysis
func (v *Validator) AnalyzeContext(match string, context detector.ContextInfo) float64 {
	// Identify the platform for this match
	platform := v.identifyPlatform(match)
	if platform == "" {
		platform = "unknown"
	}

	// Use the platform-specific analysis
	return v.analyzeContextWithPlatform(match, platform, context)
}

// detectKeywordsInContext performs detailed keyword detection in the context window
// Returns lists of found keywords for enhanced metadata and analysis
func (v *Validator) detectKeywordsInContext(context detector.ContextInfo, platform string) ([]string, []string, []string) {
	// Combine all context text for comprehensive keyword analysis
	var sb strings.Builder
	sb.WriteString(context.BeforeText)
	sb.WriteString(" ")
	sb.WriteString(context.FullLine)
	sb.WriteString(" ")
	sb.WriteString(context.AfterText)
	fullContext := strings.ToLower(sb.String())

	var foundPositiveKeywords []string
	var foundNegativeKeywords []string
	var foundPlatformKeywords []string

	// Detect general positive keywords
	for _, keyword := range v.positiveKeywords {
		if strings.Contains(fullContext, strings.ToLower(keyword)) {
			foundPositiveKeywords = append(foundPositiveKeywords, keyword)
		}
	}

	// Detect general negative keywords
	for _, keyword := range v.negativeKeywords {
		if strings.Contains(fullContext, strings.ToLower(keyword)) {
			foundNegativeKeywords = append(foundNegativeKeywords, keyword)
		}
	}

	// Detect platform-specific keywords
	if platformKeywords, exists := v.platformKeywords[platform]; exists {
		for _, keyword := range platformKeywords {
			if strings.Contains(fullContext, strings.ToLower(keyword)) {
				foundPlatformKeywords = append(foundPlatformKeywords, keyword)
			}
		}
	}

	return foundPositiveKeywords, foundNegativeKeywords, foundPlatformKeywords
}

// analyzeContextWindow performs detailed analysis of the context window
// Returns structured information about the context for enhanced confidence scoring
func (v *Validator) analyzeContextWindow(context detector.ContextInfo, platform string) map[string]any {
	analysis := make(map[string]any)

	// Get keyword detection results
	positiveKeywords, negativeKeywords, platformKeywords := v.detectKeywordsInContext(context, platform)

	// Store keyword analysis results
	analysis["positive_keywords"] = positiveKeywords
	analysis["negative_keywords"] = negativeKeywords
	analysis["platform_keywords"] = platformKeywords

	// Analyze context window characteristics
	beforeTextLength := len(context.BeforeText)
	afterTextLength := len(context.AfterText)
	fullLineLength := len(context.FullLine)

	analysis["context_window_size"] = beforeTextLength + afterTextLength + fullLineLength
	analysis["before_text_length"] = beforeTextLength
	analysis["after_text_length"] = afterTextLength
	analysis["full_line_length"] = fullLineLength

	// Check for URL indicators in context
	fullContext := strings.ToLower(context.BeforeText + " " + context.FullLine + " " + context.AfterText)
	analysis["has_url_indicators"] = strings.Contains(fullContext, "http://") || strings.Contains(fullContext, "https://")
	analysis["has_at_symbol"] = strings.Contains(fullContext, "@")

	// Check for common false positive patterns
	falsePositiveIndicators := []string{
		"example.com", "test.com", "placeholder", "lorem ipsum",
		"sample data", "dummy", "fake", "not real", "for demonstration",
	}

	var foundFalsePositiveIndicators []string
	for _, indicator := range falsePositiveIndicators {
		if strings.Contains(fullContext, indicator) {
			foundFalsePositiveIndicators = append(foundFalsePositiveIndicators, indicator)
		}
	}
	analysis["false_positive_indicators"] = foundFalsePositiveIndicators
	analysis["has_false_positive_indicators"] = len(foundFalsePositiveIndicators) > 0

	return analysis
}

// extractUsername extracts the username/handle from a social media match
func (v *Validator) extractUsername(match string, platform string) string {
	// Handle different platform URL formats
	switch platform {
	case "linkedin", "linkedin_patterns":
		// Extract from LinkedIn URLs: linkedin.com/in/username, linkedin.com/company/name
		if strings.Contains(match, "/in/") {
			parts := strings.Split(match, "/in/")
			if len(parts) > 1 {
				username := strings.Split(parts[1], "/")[0]
				return strings.TrimSpace(username)
			}
		}
		if strings.Contains(match, "/company/") {
			parts := strings.Split(match, "/company/")
			if len(parts) > 1 {
				username := strings.Split(parts[1], "/")[0]
				return strings.TrimSpace(username)
			}
		}
		if strings.Contains(match, "/pub/") {
			parts := strings.Split(match, "/pub/")
			if len(parts) > 1 {
				username := strings.Split(parts[1], "/")[0]
				return strings.TrimSpace(username)
			}
		}

	case "twitter", "twitter_patterns":
		// Extract from Twitter URLs: twitter.com/username, x.com/username
		if strings.Contains(match, "twitter.com/") || strings.Contains(match, "x.com/") {
			parts := strings.Split(match, "/")
			if len(parts) > 0 {
				username := parts[len(parts)-1]
				return strings.TrimSpace(username)
			}
		}
		// Extract from @handles
		if strings.HasPrefix(match, "@") {
			return strings.TrimSpace(match[1:])
		}

	case "github", "github_patterns":
		// Extract from GitHub URLs: github.com/username or github.com/username/repo
		if strings.Contains(match, "github.com/") {
			parts := strings.Split(match, "github.com/")
			if len(parts) > 1 {
				pathParts := strings.Split(parts[1], "/")
				if len(pathParts) > 0 {
					username := pathParts[0]
					return strings.TrimSpace(username)
				}
			}
		}
		// Extract from GitHub Pages: username.github.io
		if strings.Contains(match, ".github.io") {
			parts := strings.Split(match, ".")
			if len(parts) > 0 {
				username := strings.Split(parts[0], "//")[len(strings.Split(parts[0], "//"))-1]
				return strings.TrimSpace(username)
			}
		}

	case "facebook", "facebook_patterns":
		// Extract from Facebook URLs: facebook.com/username, fb.com/username
		if strings.Contains(match, "facebook.com/") || strings.Contains(match, "fb.com/") {
			parts := strings.Split(match, "/")
			if len(parts) > 0 {
				username := parts[len(parts)-1]
				// Skip profile.php URLs
				if username != "profile.php" {
					return strings.TrimSpace(username)
				}
			}
		}

	case "instagram", "instagram_patterns":
		// Extract from Instagram URLs: instagram.com/username/
		if strings.Contains(match, "instagram.com/") || strings.Contains(match, "instagr.am/") {
			parts := strings.Split(match, "/")
			for i, part := range parts {
				if (part == "instagram.com" || part == "instagr.am") && i+1 < len(parts) {
					username := parts[i+1]
					return strings.TrimSpace(username)
				}
			}
		}

	case "youtube", "youtube_patterns":
		// Extract from YouTube URLs: youtube.com/user/name, youtube.com/c/name, youtube.com/@name
		if strings.Contains(match, "youtube.com/") {
			if strings.Contains(match, "/user/") || strings.Contains(match, "/c/") || strings.Contains(match, "/channel/") {
				parts := strings.Split(match, "/")
				if len(parts) > 0 {
					username := parts[len(parts)-1]
					return strings.TrimSpace(username)
				}
			}
			if strings.Contains(match, "/@") {
				parts := strings.Split(match, "/@")
				if len(parts) > 1 {
					username := strings.Split(parts[1], "/")[0]
					return strings.TrimSpace(username)
				}
			}
		}

	case "tiktok", "tiktok_patterns":
		// Extract from TikTok URLs: tiktok.com/@username/
		if strings.Contains(match, "tiktok.com/@") {
			parts := strings.Split(match, "/@")
			if len(parts) > 1 {
				username := strings.Split(parts[1], "/")[0]
				return strings.TrimSpace(username)
			}
		}

	default:
		// Generic extraction for other platforms
		parts := strings.Split(match, "/")
		if len(parts) > 0 {
			username := parts[len(parts)-1]
			return strings.TrimSpace(username)
		}
	}

	return ""
}

// determinePatternType determines the type of social media pattern (URL, handle, etc.)
func (v *Validator) determinePatternType(match string, platform string) string {
	matchLower := strings.ToLower(match)

	// Check for handle patterns first
	if strings.HasPrefix(match, "@") {
		return "handle"
	}

	// Check for domain patterns
	if strings.Contains(matchLower, ".github.io") {
		return "github_pages"
	}

	// Check for URL patterns
	if strings.HasPrefix(matchLower, "http://") || strings.HasPrefix(matchLower, "https://") {
		// Determine specific URL type based on content
		if strings.Contains(matchLower, "/profile") || strings.Contains(matchLower, "/in/") {
			return "profile_url"
		}
		if strings.Contains(matchLower, "/company") || strings.Contains(matchLower, "/c/") {
			return "company_url"
		}
		if strings.Contains(matchLower, "/channel/") || strings.Contains(matchLower, "/user/") {
			return "channel_url"
		}
		// GitHub specific check
		if strings.Contains(matchLower, "github.com") {
			return "profile_url"
		}
		return "profile_url" // Default for URLs
	}

	// Default pattern type
	return "reference"
}

// getConfidenceFactors returns a detailed breakdown of confidence factors for debugging and metadata
func (v *Validator) getConfidenceFactors(match string, platform string, checks map[string]bool, contextImpact float64) map[string]float64 {
	factors := make(map[string]float64)

	// Platform-specific bonus
	platformBonus := v.getPlatformConfidenceBonus(platform)
	factors["platform_bonus"] = platformBonus

	// Individual validation check contributions
	if checks["platform_identified"] {
		factors["platform_identification"] = 5.0
	} else {
		factors["platform_identification"] = -90.0 // Major penalty for unknown platform
	}

	if checks["valid_url_format"] {
		factors["url_format_validation"] = 30.0
	} else if strings.Contains(match, "://") {
		factors["url_format_validation"] = -10.0 // Penalty for invalid URL format
	} else {
		factors["url_format_validation"] = 15.0 // Non-URL patterns get base score
	}

	if checks["valid_username_format"] {
		factors["username_format_validation"] = 25.0
	} else if v.extractUsername(match, platform) != "" {
		factors["username_format_validation"] = -15.0 // Penalty for invalid username
	} else {
		factors["username_format_validation"] = -5.0 // Small penalty for no username
	}

	if checks["platform_specific_validation"] {
		factors["platform_specific_checks"] = 20.0
	} else {
		factors["platform_specific_checks"] = -10.0 // Penalty for failing platform checks
	}

	if checks["pattern_specificity"] {
		factors["pattern_specificity"] = 15.0
	} else {
		factors["pattern_specificity"] = -20.0 // Strong penalty for non-specific patterns
	}

	if checks["reasonable_length"] {
		factors["length_validation"] = 10.0
	} else {
		factors["length_validation"] = -15.0 // Penalty for unreasonable length
	}

	if checks["domain_validation"] {
		factors["domain_validation"] = 12.0
	} else if strings.Contains(match, "://") {
		factors["domain_validation"] = -8.0 // Penalty for invalid domain in URLs
	} else {
		factors["domain_validation"] = 0.0 // No domain to validate
	}

	if checks["valid_character_set"] {
		factors["character_set_validation"] = 8.0
	} else {
		factors["character_set_validation"] = -12.0 // Penalty for invalid characters
	}

	if checks["valid_path_structure"] {
		factors["path_structure_validation"] = 10.0
	} else if strings.Contains(match, "://") {
		factors["path_structure_validation"] = -8.0 // Penalty for invalid path in URLs
	} else {
		factors["path_structure_validation"] = 0.0 // No path to validate
	}

	if checks["not_false_positive"] {
		factors["false_positive_prevention"] = 0.0 // No bonus, just avoiding penalty
	} else {
		factors["false_positive_prevention"] = -30.0 // Strong penalty for likely false positives
	}

	// Context analysis impact
	factors["context_impact"] = contextImpact

	// Calculate total confidence for verification
	totalConfidence := 0.0
	for _, value := range factors {
		totalConfidence += value
	}
	factors["calculated_total"] = totalConfidence

	return factors
}

// getValidationDetails returns detailed information about each validation check
func (v *Validator) getValidationDetails(match string, platform string, checks map[string]bool) map[string]any {
	details := make(map[string]any)

	// Platform identification details
	details["platform_identification"] = map[string]any{
		"identified_platform":   platform,
		"platform_confidence":   v.getPlatformConfidenceBonus(platform),
		"identification_method": v.getIdentificationMethod(match, platform),
	}

	// URL format validation details
	if strings.Contains(match, "://") {
		details["url_format"] = map[string]any{
			"is_url":       true,
			"valid_format": checks["valid_url_format"],
			"protocol":     v.extractProtocol(match),
			"domain":       v.extractDomain(match),
			"path":         v.extractPath(match),
		}
	} else {
		details["url_format"] = map[string]any{
			"is_url":       false,
			"pattern_type": v.determinePatternType(match, platform),
		}
	}

	// Username extraction and validation details
	username := v.extractUsername(match, platform)
	details["username_validation"] = map[string]any{
		"extracted_username":    username,
		"username_length":       len(username),
		"valid_format":          checks["valid_username_format"],
		"platform_requirements": v.getUsernameRequirements(platform),
	}

	// Platform-specific validation details
	details["platform_specific"] = map[string]any{
		"validation_passed": checks["platform_specific_validation"],
		"platform_rules":    v.getPlatformRules(platform),
		"specific_checks":   v.getSpecificCheckResults(match, platform),
	}

	// Pattern specificity details
	details["pattern_specificity"] = map[string]any{
		"is_specific":         checks["pattern_specificity"],
		"specificity_score":   v.calculateSpecificityScore(match, platform),
		"specificity_factors": v.getSpecificityFactors(match, platform),
	}

	// Length validation details
	details["length_validation"] = map[string]any{
		"match_length":          len(match),
		"reasonable_length":     checks["reasonable_length"],
		"platform_length_range": v.getPlatformLengthRange(platform),
	}

	// Domain validation details (for URLs)
	if strings.Contains(match, "://") {
		details["domain_validation"] = map[string]any{
			"valid_domain":     checks["domain_validation"],
			"expected_domains": v.getExpectedDomains(platform),
			"actual_domain":    v.extractDomain(match),
		}
	}

	// Character set validation details
	details["character_set"] = map[string]any{
		"valid_characters":   checks["valid_character_set"],
		"allowed_characters": v.getAllowedCharacters(platform),
		"invalid_characters": v.findInvalidCharacters(match, platform),
	}

	// Path structure validation details (for URLs)
	if strings.Contains(match, "://") {
		details["path_structure"] = map[string]any{
			"valid_structure":   checks["valid_path_structure"],
			"expected_patterns": v.getExpectedPathPatterns(platform),
			"actual_path":       v.extractPath(match),
		}
	}

	// False positive prevention details
	details["false_positive_prevention"] = map[string]any{
		"not_false_positive":        checks["not_false_positive"],
		"false_positive_indicators": v.findFalsePositiveIndicators(match),
		"confidence_impact":         v.getFalsePositiveImpact(match),
	}

	return details
}

// Helper methods for validation details

func (v *Validator) getIdentificationMethod(match string, platform string) string {
	if strings.Contains(strings.ToLower(match), platform) {
		return "domain_based"
	}
	if strings.HasPrefix(match, "@") && platform == "twitter" {
		return "handle_pattern"
	}
	return "pattern_matching"
}

func (v *Validator) extractProtocol(match string) string {
	if strings.HasPrefix(strings.ToLower(match), "https://") {
		return "https"
	}
	if strings.HasPrefix(strings.ToLower(match), "http://") {
		return "http"
	}
	return ""
}

func (v *Validator) extractDomain(match string) string {
	if !strings.Contains(match, "://") {
		return ""
	}
	parts := strings.Split(match, "://")
	if len(parts) < 2 {
		return ""
	}
	domainPart := strings.Split(parts[1], "/")[0]
	return domainPart
}

func (v *Validator) extractPath(match string) string {
	if !strings.Contains(match, "://") {
		return ""
	}
	parts := strings.Split(match, "://")
	if len(parts) < 2 {
		return ""
	}
	pathParts := strings.Split(parts[1], "/")
	if len(pathParts) <= 1 {
		return "/"
	}
	return "/" + strings.Join(pathParts[1:], "/")
}

func (v *Validator) getUsernameRequirements(platform string) map[string]any {
	switch platform {
	case "linkedin", "linkedin_patterns":
		return map[string]any{
			"min_length":    3,
			"max_length":    100,
			"allowed_chars": "alphanumeric, hyphens, underscores",
		}
	case "twitter", "twitter_patterns":
		return map[string]any{
			"min_length":    1,
			"max_length":    15,
			"allowed_chars": "alphanumeric, underscores",
		}
	case "github", "github_patterns":
		return map[string]any{
			"min_length":    1,
			"max_length":    39,
			"allowed_chars": "alphanumeric, hyphens (not at start/end)",
		}
	default:
		return map[string]any{
			"min_length":    1,
			"max_length":    100,
			"allowed_chars": "platform-specific",
		}
	}
}

func (v *Validator) getPlatformRules(platform string) []string {
	switch platform {
	case "linkedin", "linkedin_patterns":
		return []string{"must contain /in/, /company/, or /pub/", "no double slashes"}
	case "twitter", "twitter_patterns":
		return []string{"handles must be 1-15 chars", "URLs must not be tweet links"}
	case "github", "github_patterns":
		return []string{"must have username", "can include repository name"}
	default:
		return []string{"platform-specific validation"}
	}
}

func (v *Validator) getSpecificCheckResults(match string, platform string) map[string]bool {
	results := make(map[string]bool)
	matchLower := strings.ToLower(match)

	switch platform {
	case "linkedin", "linkedin_patterns":
		results["has_profile_path"] = strings.Contains(matchLower, "/in/")
		results["has_company_path"] = strings.Contains(matchLower, "/company/")
		results["no_double_slashes"] = !strings.Contains(matchLower, "//")
	case "twitter", "twitter_patterns":
		results["valid_handle_length"] = len(match) >= 2 && len(match) <= 16
		results["not_tweet_url"] = !strings.Contains(matchLower, "/status/")
	case "github", "github_patterns":
		results["has_username"] = v.extractUsername(match, platform) != ""
		results["valid_structure"] = strings.Contains(matchLower, "github.com") || strings.Contains(matchLower, "github.io")
	}

	return results
}

func (v *Validator) calculateSpecificityScore(match string, platform string) float64 {
	score := 0.0

	// Length contributes to specificity
	if len(match) > 10 {
		score += 20.0
	}

	// Platform domain presence
	if strings.Contains(strings.ToLower(match), platform) {
		score += 30.0
	}

	// Path specificity for URLs
	if strings.Contains(match, "://") && strings.Count(match, "/") > 2 {
		score += 25.0
	}

	// Username extractability
	if v.extractUsername(match, platform) != "" {
		score += 25.0
	}

	return score
}

func (v *Validator) getSpecificityFactors(match string, platform string) []string {
	factors := []string{}

	if len(match) > 10 {
		factors = append(factors, "sufficient_length")
	}
	if strings.Contains(strings.ToLower(match), platform) {
		factors = append(factors, "platform_domain_present")
	}
	if strings.Contains(match, "://") {
		factors = append(factors, "full_url_format")
	}
	if v.extractUsername(match, platform) != "" {
		factors = append(factors, "extractable_username")
	}

	return factors
}

func (v *Validator) getPlatformLengthRange(platform string) map[string]int {
	switch platform {
	case "twitter", "twitter_patterns":
		if strings.HasPrefix("@", "@") { // Handle case
			return map[string]int{"min": 2, "max": 16}
		}
		return map[string]int{"min": 15, "max": 150}
	case "linkedin", "linkedin_patterns":
		return map[string]int{"min": 10, "max": 300}
	case "github", "github_patterns":
		return map[string]int{"min": 10, "max": 250}
	default:
		return map[string]int{"min": 5, "max": 200}
	}
}

func (v *Validator) getExpectedDomains(platform string) []string {
	switch platform {
	case "linkedin", "linkedin_patterns":
		return []string{"linkedin.com"}
	case "twitter", "twitter_patterns":
		return []string{"twitter.com", "x.com"}
	case "github", "github_patterns":
		return []string{"github.com", "github.io"}
	case "facebook", "facebook_patterns":
		return []string{"facebook.com", "fb.com"}
	case "instagram", "instagram_patterns":
		return []string{"instagram.com", "instagr.am"}
	case "youtube", "youtube_patterns":
		return []string{"youtube.com", "youtu.be"}
	case "tiktok", "tiktok_patterns":
		return []string{"tiktok.com"}
	default:
		return []string{"platform-specific"}
	}
}

func (v *Validator) getAllowedCharacters(platform string) string {
	switch platform {
	case "linkedin", "linkedin_patterns":
		return "a-zA-Z0-9._-"
	case "twitter", "twitter_patterns":
		return "a-zA-Z0-9_"
	case "github", "github_patterns":
		return "a-zA-Z0-9- (not at start/end)"
	case "facebook", "facebook_patterns":
		return "a-zA-Z0-9._"
	case "instagram", "instagram_patterns":
		return "a-zA-Z0-9_."
	default:
		return "platform-specific"
	}
}

func (v *Validator) findInvalidCharacters(match string, platform string) []string {
	username := v.extractUsername(match, platform)
	if username == "" {
		return []string{}
	}

	var allowedPattern *regexp.Regexp
	switch platform {
	case "linkedin", "linkedin_patterns":
		allowedPattern = reNotAlnumDotUnderscoreDash
	case "twitter", "twitter_patterns":
		allowedPattern = reNotAlnumUnderscore
	case "github", "github_patterns":
		allowedPattern = reNotAlnumDash
	default:
		allowedPattern = reNotAlnumDotUnderscoreDash
	}

	invalidChars := allowedPattern.FindAllString(username, -1)
	return invalidChars
}

func (v *Validator) getExpectedPathPatterns(platform string) []string {
	switch platform {
	case "linkedin", "linkedin_patterns":
		return []string{"/in/username", "/company/name", "/pub/name"}
	case "twitter", "twitter_patterns":
		return []string{"/username"}
	case "github", "github_patterns":
		return []string{"/username", "/username/repo"}
	case "youtube", "youtube_patterns":
		return []string{"/user/name", "/c/name", "/channel/id", "/@name"}
	default:
		return []string{"platform-specific"}
	}
}

func (v *Validator) findFalsePositiveIndicators(match string) []string {
	indicators := []string{}
	matchLower := strings.ToLower(match)

	falsePositivePatterns := []string{
		"example", "test", "placeholder", "demo", "sample",
		"dummy", "fake", "template", "mock", "tutorial",
	}

	for _, pattern := range falsePositivePatterns {
		if strings.Contains(matchLower, pattern) {
			indicators = append(indicators, pattern)
		}
	}

	return indicators
}

func (v *Validator) getFalsePositiveImpact(match string) float64 {
	indicators := v.findFalsePositiveIndicators(match)
	if len(indicators) > 0 {
		return -30.0 // Strong negative impact
	}
	return 0.0
}

// getPlatformNames returns a slice of platform names from a map
// Helper function for logging platform names
func (v *Validator) getPlatformNames(platformMap any) []string {
	var names []string

	switch pm := platformMap.(type) {
	case map[string][]string:
		for platform := range pm {
			names = append(names, platform)
		}
	case map[string][]*regexp.Regexp:
		for platform := range pm {
			names = append(names, platform)
		}
	}

	return names
}

// identifyProfileClusters groups matches into potential profile clusters
// This method identifies matches that might belong to the same user or related profiles.
//
// Performance: matches can only be related if they are within the proximity
// threshold, which calculateMatchDistance derives purely from line numbers
// (|Δline| × 80 vs the 500-char threshold ⇒ at most ~6 lines apart). Rather than
// compare all M² pairs, candidates are indexed by line number and the inner
// search is bounded to the line window around each match. This yields the
// identical grouping (matches outside the window always fail the proximity
// gate) while keeping the work linear in the number of nearby matches.
func (v *Validator) identifyProfileClusters(matches []detector.Match) [][]detector.Match {
	if len(matches) <= 1 {
		// Single or no matches - return as individual clusters
		var clusters [][]detector.Match
		for _, match := range matches {
			clusters = append(clusters, []detector.Match{match})
		}
		return clusters
	}

	// Index match indices by line number so the neighbor search stays local.
	byLine := make(map[int][]int, len(matches))
	for i, m := range matches {
		byLine[m.LineNumber] = append(byLine[m.LineNumber], i)
	}

	// Group matches by proximity and similarity
	var clusters [][]detector.Match
	processed := make(map[int]bool)

	for i := range matches {
		if processed[i] {
			continue
		}
		match := matches[i]

		// Start a new cluster with this match
		cluster := []detector.Match{match}
		processed[i] = true

		// Gather candidate indices from the bounded line window and process them
		// in ascending original-index order, preserving the original slice-order
		// cluster membership for any matches that are actually related.
		baseLine := match.LineNumber
		var candidates []int
		for ln := baseLine - clusterProximityLineWindow; ln <= baseLine+clusterProximityLineWindow; ln++ {
			candidates = append(candidates, byLine[ln]...)
		}
		sort.Ints(candidates)

		for _, j := range candidates {
			if processed[j] || i == j {
				continue
			}

			// Check if matches are related (same user, similar usernames, etc.)
			if v.areMatchesRelated(match, matches[j]) {
				cluster = append(cluster, matches[j])
				processed[j] = true
			}
		}

		clusters = append(clusters, cluster)
	}

	return clusters
}

// areMatchesRelated determines if two social media matches are related
// This checks for same user indicators, similar usernames, or platform cross-references
func (v *Validator) areMatchesRelated(match1, match2 detector.Match) bool {
	// Check proximity - matches should be reasonably close to each other
	if !v.areMatchesInProximity(match1, match2) {
		return false
	}

	// Extract usernames and platforms for comparison
	username1 := v.extractUsernameFromMatch(match1)
	username2 := v.extractUsernameFromMatch(match2)
	platform1 := v.extractPlatformFromMatch(match1)
	platform2 := v.extractPlatformFromMatch(match2)

	// Same username on different platforms suggests same user
	if username1 != "" && username2 != "" && strings.EqualFold(username1, username2) && platform1 != platform2 {
		return true
	}

	// Similar usernames (with minor variations) might be the same user
	if username1 != "" && username2 != "" && v.areSimilarUsernames(username1, username2) {
		return true
	}

	// Check for cross-platform references in context
	if v.hasContextualCrossReference(match1, match2) {
		return true
	}

	// Check for consistent branding or naming patterns
	if v.hasConsistentBranding(match1, match2) {
		return true
	}

	return false
}

// areMatchesInProximity checks if two matches are within the proximity threshold
func (v *Validator) areMatchesInProximity(match1, match2 detector.Match) bool {
	// Calculate character distance between matches
	distance := v.calculateMatchDistance(match1, match2)
	return distance <= v.clusteringConfig.ProximityThreshold
}

// calculateMatchDistance calculates the character distance between two matches
func (v *Validator) calculateMatchDistance(match1, match2 detector.Match) int {
	// Use line number information if available
	if match1.LineNumber != 0 && match2.LineNumber != 0 {
		lineDiff := match1.LineNumber - match2.LineNumber
		if lineDiff < 0 {
			lineDiff = -lineDiff
		}

		// Approximate character distance based on line difference
		// Assume average line length of 80 characters
		return lineDiff * 80
	}

	// Default: assume they're close if we can't calculate distance
	return 100
}

// extractUsernameFromMatch extracts the username from a social media match
func (v *Validator) extractUsernameFromMatch(match detector.Match) string {
	// Try to get platform from metadata first
	var platform string
	if match.Metadata != nil {
		if p, ok := match.Metadata["platform"].(string); ok {
			platform = p
		}
	}

	// If no platform in metadata, identify it from the match text
	if platform == "" {
		platform = v.identifyPlatform(match.Text)
	}

	return v.extractUsername(match.Text, platform)
}

// extractPlatformFromMatch extracts the platform from a social media match
func (v *Validator) extractPlatformFromMatch(match detector.Match) string {
	// Try to get platform from metadata first
	if match.Metadata != nil {
		if platform, ok := match.Metadata["platform"].(string); ok {
			return platform
		}
	}

	// Fallback: identify platform from match text
	return v.identifyPlatform(match.Text)
}

// areSimilarUsernames checks if two usernames are similar (same user with minor variations)
func (v *Validator) areSimilarUsernames(username1, username2 string) bool {
	// Exact match (case insensitive)
	if strings.EqualFold(username1, username2) {
		return true
	}

	// Remove common variations (dots, underscores, numbers)
	clean1 := v.cleanUsernameForComparison(username1)
	clean2 := v.cleanUsernameForComparison(username2)

	if strings.EqualFold(clean1, clean2) {
		return true
	}

	// Check if one is a substring of the other (with reasonable length)
	if len(username1) >= 4 && len(username2) >= 4 {
		if strings.Contains(strings.ToLower(username1), strings.ToLower(username2)) ||
			strings.Contains(strings.ToLower(username2), strings.ToLower(username1)) {
			return true
		}
	}

	return false
}

// cleanUsernameForComparison removes common variations from usernames for comparison
func (v *Validator) cleanUsernameForComparison(username string) string {
	// Remove dots, underscores, and trailing numbers
	cleaned := strings.ReplaceAll(username, ".", "")
	cleaned = strings.ReplaceAll(cleaned, "_", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")

	// Remove trailing numbers (common variation)
	for len(cleaned) > 0 && cleaned[len(cleaned)-1] >= '0' && cleaned[len(cleaned)-1] <= '9' {
		cleaned = cleaned[:len(cleaned)-1]
	}

	return cleaned
}

// hasContextualCrossReference checks if matches have contextual cross-references
func (v *Validator) hasContextualCrossReference(match1, match2 detector.Match) bool {
	// Check if the context around one match mentions the other platform
	platform1 := v.extractPlatformFromMatch(match1)
	platform2 := v.extractPlatformFromMatch(match2)

	// Look for platform keywords in the context of each match
	if platform2 != "" {
		contextText := strings.ToLower(match1.Context.BeforeText + " " + match1.Context.AfterText)
		if strings.Contains(contextText, platform2) {
			return true
		}
	}

	if platform1 != "" {
		contextText := strings.ToLower(match2.Context.BeforeText + " " + match2.Context.AfterText)
		if strings.Contains(contextText, platform1) {
			return true
		}
	}

	return false
}

// hasConsistentBranding checks if matches show consistent branding or naming patterns
func (v *Validator) hasConsistentBranding(match1, match2 detector.Match) bool {
	// Extract potential brand/name elements from usernames
	username1 := v.extractUsernameFromMatch(match1)
	username2 := v.extractUsernameFromMatch(match2)

	if username1 == "" || username2 == "" {
		return false
	}

	// Look for common brand elements (first part of username, etc.)
	parts1 := v.extractBrandElements(username1)
	parts2 := v.extractBrandElements(username2)

	// Check for overlap in brand elements
	for _, part1 := range parts1 {
		for _, part2 := range parts2 {
			if len(part1) >= 3 && len(part2) >= 3 && strings.EqualFold(part1, part2) {
				return true
			}
		}
	}

	return false
}

// extractBrandElements extracts potential brand elements from a username
func (v *Validator) extractBrandElements(username string) []string {
	var elements []string

	// Split by common separators
	separators := []string{"_", ".", "-", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9"}
	parts := []string{username}

	for _, sep := range separators {
		var newParts []string
		for _, part := range parts {
			newParts = append(newParts, strings.Split(part, sep)...)
		}
		parts = newParts
	}

	// Filter out short parts and numbers
	for _, part := range parts {
		if len(part) >= 3 && !v.isNumeric(part) {
			elements = append(elements, part)
		}
	}

	return elements
}

// isNumeric checks if a string is purely numeric
func (v *Validator) isNumeric(s string) bool {
	for _, char := range s {
		if char < '0' || char > '9' {
			return false
		}
	}
	return len(s) > 0
}

// analyzeSocialMediaClusteringContext analyzes whether multiple social media matches
// form a coherent profile cluster that should be reconstructed into a single finding
func (v *Validator) analyzeSocialMediaClusteringContext(matches []detector.Match) SocialMediaClusteringAnalysis {
	// Initialize analysis result with safe defaults
	analysis := SocialMediaClusteringAnalysis{
		IsProfileCluster:     false,
		ClusterType:          "unknown",
		Confidence:           0.0,
		ProximityScore:       0.0,
		PlatformGrouping:     []string{},
		ShouldReconstruct:    false,
		ReconstructionReason: "no_analysis_performed",
		UserIdentifiers:      []string{},
		ClusteringFactors:    make(map[string]float64),
	}

	// Bounds checking for edge cases
	if len(matches) == 0 {
		analysis.ReconstructionReason = "no_matches"
		return analysis
	}

	if len(matches) == 1 {
		analysis.ReconstructionReason = "single_match"
		return analysis
	}

	// Add error handling for analysis steps
	defer func() {
		if r := recover(); r != nil {
			// Log panic recovery and provide safe fallback
			if v.observer != nil && v.observer.Debug() != nil {
				v.observer.Debug().LogDetail("socialmedia",
					fmt.Sprintf("Recovered from panic during social media clustering analysis: %v", r))
			}

			// Reset to safe defaults
			analysis.IsProfileCluster = false
			analysis.ShouldReconstruct = false
			analysis.ReconstructionReason = "analysis_error_fallback"
		}
	}()

	// Step 1: Calculate proximity score
	analysis.ProximityScore = v.calculateClusterProximityScore(matches)

	// Step 2: Identify platform groupings
	analysis.PlatformGrouping = v.identifyPlatformGroupings(matches)

	// Step 3: Extract user identifiers
	analysis.UserIdentifiers = v.extractUserIdentifiers(matches)

	// Step 4: Calculate clustering factors
	analysis.ClusteringFactors = v.calculateClusteringFactors(matches, analysis)

	// Step 5: Determine if this appears to be a profile cluster
	analysis.IsProfileCluster = v.isProfileClusterPattern(matches, analysis)

	// Step 6: Classify the cluster type
	analysis.ClusterType = v.classifyClusterType(matches, analysis)

	// Step 7: Calculate confidence for the clustering analysis
	analysis.Confidence = v.calculateClusteringConfidence(matches, analysis)

	// Step 8: Make final reconstruction decision
	analysis.ShouldReconstruct, analysis.ReconstructionReason = v.makeClusteringDecision(analysis)

	// Log the analysis decision in debug mode
	if v.observer != nil && v.observer.Debug() != nil {
		v.logClusteringAnalysis(matches, analysis)
	}

	return analysis
}

// calculateClusterProximityScore calculates how close the matches are to each other
func (v *Validator) calculateClusterProximityScore(matches []detector.Match) float64 {
	if len(matches) <= 1 {
		return 0.0
	}

	totalDistance := 0
	pairCount := 0

	// Calculate average distance between all pairs
	for i := 0; i < len(matches); i++ {
		for j := i + 1; j < len(matches); j++ {
			distance := v.calculateMatchDistance(matches[i], matches[j])
			totalDistance += distance
			pairCount++
		}
	}

	if pairCount == 0 {
		return 0.0
	}

	avgDistance := float64(totalDistance) / float64(pairCount)

	// Convert distance to proximity score (0.0 to 1.0)
	// Closer matches get higher scores
	maxDistance := float64(v.clusteringConfig.ProximityThreshold)
	if avgDistance >= maxDistance {
		return 0.0
	}

	return (maxDistance - avgDistance) / maxDistance
}

// identifyPlatformGroupings identifies which platforms are represented in the cluster
func (v *Validator) identifyPlatformGroupings(matches []detector.Match) []string {
	platformSet := make(map[string]bool)

	for _, match := range matches {
		platform := v.extractPlatformFromMatch(match)
		if platform != "" {
			platformSet[platform] = true
		}
	}

	var platforms []string
	for platform := range platformSet {
		platforms = append(platforms, platform)
	}
	// Sorted so the cluster metadata (and thus JSON/YAML/SARIF output) is stable
	// across runs; map iteration order is randomized.
	sort.Strings(platforms)

	return platforms
}

// extractUserIdentifiers extracts potential user identifiers from the matches
func (v *Validator) extractUserIdentifiers(matches []detector.Match) []string {
	identifierSet := make(map[string]bool)

	for _, match := range matches {
		username := v.extractUsernameFromMatch(match)
		if username != "" {
			identifierSet[username] = true

			// Also add cleaned version for comparison
			cleaned := v.cleanUsernameForComparison(username)
			if cleaned != "" && cleaned != username {
				identifierSet[cleaned] = true
			}
		}
	}

	var identifiers []string
	for identifier := range identifierSet {
		identifiers = append(identifiers, identifier)
	}
	// Sorted so the cluster metadata (and thus JSON/YAML/SARIF output) is stable
	// across runs; map iteration order is randomized.
	sort.Strings(identifiers)

	return identifiers
}

// calculateClusteringFactors calculates various factors that contribute to clustering decision
func (v *Validator) calculateClusteringFactors(matches []detector.Match, analysis SocialMediaClusteringAnalysis) map[string]float64 {
	factors := make(map[string]float64)

	// Factor 1: Platform diversity (more platforms = higher clustering potential)
	factors["platform_diversity"] = float64(len(analysis.PlatformGrouping)) * 5.0

	// Factor 2: Username similarity
	factors["username_similarity"] = v.calculateUsernameSimilarityFactor(analysis.UserIdentifiers)

	// Factor 3: Proximity bonus
	factors["proximity_bonus"] = analysis.ProximityScore * 10.0

	// Factor 4: Cross-reference indicators
	factors["cross_reference"] = v.calculateCrossReferenceFactor(matches)

	// Factor 5: Consistent branding
	factors["consistent_branding"] = v.calculateBrandingConsistencyFactor(matches)

	return factors
}

// calculateUsernameSimilarityFactor calculates how similar the usernames are
func (v *Validator) calculateUsernameSimilarityFactor(identifiers []string) float64 {
	if len(identifiers) <= 1 {
		return 0.0
	}

	similarityScore := 0.0
	pairCount := 0

	// Compare all pairs of identifiers
	for i := 0; i < len(identifiers); i++ {
		for j := i + 1; j < len(identifiers); j++ {
			if v.areSimilarUsernames(identifiers[i], identifiers[j]) {
				similarityScore += 15.0
			}
			pairCount++
		}
	}

	if pairCount == 0 {
		return 0.0
	}

	return similarityScore / float64(pairCount)
}

// calculateCrossReferenceFactor calculates the cross-reference factor
func (v *Validator) calculateCrossReferenceFactor(matches []detector.Match) float64 {
	crossRefScore := 0.0

	for i := 0; i < len(matches); i++ {
		for j := i + 1; j < len(matches); j++ {
			if v.hasContextualCrossReference(matches[i], matches[j]) {
				crossRefScore += 10.0
			}
		}
	}

	return crossRefScore
}

// calculateBrandingConsistencyFactor calculates the branding consistency factor
func (v *Validator) calculateBrandingConsistencyFactor(matches []detector.Match) float64 {
	brandingScore := 0.0

	for i := 0; i < len(matches); i++ {
		for j := i + 1; j < len(matches); j++ {
			if v.hasConsistentBranding(matches[i], matches[j]) {
				brandingScore += 8.0
			}
		}
	}

	return brandingScore
}

// isProfileClusterPattern determines if the matches form a profile cluster
func (v *Validator) isProfileClusterPattern(matches []detector.Match, analysis SocialMediaClusteringAnalysis) bool {
	// Must have multiple platforms for a meaningful cluster
	if len(analysis.PlatformGrouping) < 2 {
		return false
	}

	// Must have reasonable proximity
	if analysis.ProximityScore < 0.3 {
		return false
	}

	// Must have some similarity indicators
	totalFactorScore := 0.0
	for _, score := range analysis.ClusteringFactors {
		totalFactorScore += score
	}

	return totalFactorScore >= 20.0 // Minimum threshold for clustering
}

// classifyClusterType determines the specific type of profile cluster
func (v *Validator) classifyClusterType(matches []detector.Match, analysis SocialMediaClusteringAnalysis) string {
	// Check for same user across multiple platforms
	if len(analysis.PlatformGrouping) >= 2 && analysis.ClusteringFactors["username_similarity"] >= 10.0 {
		return "same_user_multi_platform"
	}

	// Check for related profiles (similar but not identical)
	if analysis.ClusteringFactors["consistent_branding"] >= 5.0 {
		return "related_profiles"
	}

	// Check for fragmented references
	if analysis.ProximityScore >= 0.7 && len(matches) >= 3 {
		return "fragmented_references"
	}

	// Default to mixed cluster
	return "mixed_cluster"
}

// calculateClusteringConfidence calculates confidence for profile clustering
func (v *Validator) calculateClusteringConfidence(matches []detector.Match, analysis SocialMediaClusteringAnalysis) float64 {
	if len(matches) <= 1 {
		return 0.0
	}

	baseConfidence := 30.0 // Base confidence for multiple matches

	// Add factor-based confidence
	for factor, score := range analysis.ClusteringFactors {
		switch factor {
		case "username_similarity":
			baseConfidence += score * 0.8
		case "platform_diversity":
			baseConfidence += score * 0.6
		case "cross_reference":
			baseConfidence += score * 0.9
		case "consistent_branding":
			baseConfidence += score * 0.7
		case "proximity_bonus":
			baseConfidence += score * 0.5
		}
	}

	// Apply cluster type bonus
	switch analysis.ClusterType {
	case "same_user_multi_platform":
		baseConfidence += v.clusteringConfig.ConfidenceBoosts["same_user_multi_platform"]
	case "related_profiles":
		baseConfidence += v.clusteringConfig.ConfidenceBoosts["related_profiles"]
	case "fragmented_references":
		baseConfidence += v.clusteringConfig.ConfidenceBoosts["fragmented_references"]
	}

	// Cap at maximum confidence
	if baseConfidence > v.clusteringConfig.MaxConfidence {
		baseConfidence = v.clusteringConfig.MaxConfidence
	}

	return baseConfidence
}

// makeClusteringDecision makes the final decision on whether to reconstruct
func (v *Validator) makeClusteringDecision(analysis SocialMediaClusteringAnalysis) (bool, string) {
	// Don't reconstruct if clustering is disabled
	if !v.clusteringConfig.Enabled {
		return false, "clustering_disabled"
	}

	// Don't reconstruct if not identified as a profile cluster
	if !analysis.IsProfileCluster {
		return false, "not_profile_cluster"
	}

	// Don't reconstruct if confidence is too low
	if analysis.Confidence < v.clusteringConfig.MinConfidenceThreshold {
		return false, fmt.Sprintf("confidence_too_low_%.1f", analysis.Confidence)
	}

	// Reconstruct if all conditions are met
	return true, fmt.Sprintf("profile_cluster_detected_%.1f_confidence", analysis.Confidence)
}

// reconstructSocialMediaClusterWithFallback combines related matches with graceful degradation
func (v *Validator) reconstructSocialMediaClusterWithFallback(matches []detector.Match) (detector.Match, error) {
	// Bounds checking for edge cases
	if len(matches) == 0 {
		return detector.Match{}, fmt.Errorf("no matches provided for reconstruction")
	}

	if len(matches) == 1 {
		// Single match doesn't need reconstruction
		return matches[0], nil
	}

	// Attempt reconstruction with error handling
	reconstructed, err := v.reconstructSocialMediaCluster(matches)
	if err != nil {
		// Log the error and return it for fallback handling
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia",
				fmt.Sprintf("Social media cluster reconstruction failed: %v", err))
		}
		return detector.Match{}, err
	}

	// Validate the reconstructed match
	if err := v.validateReconstructedCluster(reconstructed, matches); err != nil {
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia",
				fmt.Sprintf("Reconstructed cluster validation failed: %v", err))
		}
		return detector.Match{}, err
	}

	return reconstructed, nil
}

// reconstructSocialMediaCluster combines related matches into a single comprehensive finding
// boostPercentage expresses a confidence boost as a percentage of the base confidence,
// yielding 0 when there is no base to be a percentage OF.
//
// Without the guard this was `(boost / base) * 100` and produced `+Inf` for a zero base
// (or `NaN` when the boost was zero too). encoding/json refuses to marshal either and
// fails the WHOLE document rather than the field, so one diagnostic percentage voided an
// entire report at exit 0. See #520.
//
// The intellectual-property validator has the identical guard for the identical
// expression; the two are separate packages with no shared numeric helper, so the
// duplication is deliberate and each has its own test.
func boostPercentage(boost, base float64) float64 {
	if base == 0 {
		return 0
	}
	return (boost / base) * 100
}

func (v *Validator) reconstructSocialMediaCluster(matches []detector.Match) (detector.Match, error) {
	if len(matches) == 0 {
		return detector.Match{}, fmt.Errorf("no matches to reconstruct")
	}

	// Analyze the matches to get clustering context
	analysis := v.analyzeSocialMediaClusteringContext(matches)

	// Find the primary match (usually the one with highest confidence)
	primaryMatch := v.findPrimaryClusterMatch(matches)

	// Calculate reconstructed confidence
	reconstructedConfidence := v.calculateReconstructedClusterConfidence(matches, analysis)

	// Build consolidated match text
	consolidatedText := v.buildConsolidatedClusterText(matches)

	// Collect platforms and usernames from the original matches
	platforms := analysis.PlatformGrouping
	usernames := analysis.UserIdentifiers

	// Collect original match metadata
	originalConfidences := make([]float64, len(matches))
	originalMatchTexts := make([]string, len(matches))
	originalPlatforms := make([]string, len(matches))

	for i, match := range matches {
		originalConfidences[i] = match.Confidence
		originalMatchTexts[i] = match.Text
		originalPlatforms[i] = v.extractPlatformFromMatch(match)
	}

	// Calculate confidence boost
	confidenceBoost := reconstructedConfidence - primaryMatch.Confidence

	// Create consolidated metadata
	consolidatedMetadata := map[string]any{
		// Core clustering metadata
		"platforms":                   platforms,
		"usernames":                   usernames,
		"original_match_count":        len(matches),
		"original_confidences":        originalConfidences,
		"confidence_boost":            confidenceBoost,
		"confidence_boost_percentage": boostPercentage(confidenceBoost, primaryMatch.Confidence),

		// Clustering analysis results
		"cluster_type":          analysis.ClusterType,
		"clustering_confidence": analysis.Confidence,
		"proximity_score":       analysis.ProximityScore,
		"clustering_factors":    analysis.ClusteringFactors,
		"user_identifiers":      analysis.UserIdentifiers,

		// Original match preservation
		"original_match_texts": originalMatchTexts,
		"original_platforms":   originalPlatforms,
		"primary_match_index":  v.findPrimaryClusterMatchIndex(matches, primaryMatch),

		// The constituent matches this cluster replaced, kept so REDACTION can still
		// reach the real spans.
		//
		// Text below is consolidatedText — a rendered summary like
		// "twitter: janedoe | linkedin: janedoe" — which does not occur anywhere in the
		// document. Every redactor locates a match by searching for its Text, so the
		// cluster masks nothing, and the real spans that were correctly detected have
		// already been dropped from the returned slice. Measured: a 3-line fixture with
		// two clustered handles produced one HIGH finding at 95% and a "redacted" file
		// BYTE-IDENTICAL to the input, for all three strategies. See #289.
		//
		// The key is a literal rather than redactors.ClusterMembersKey because
		// validators must not import internal/redactors — the same reason the
		// intellectualproperty validator writes "match_text_truncated" as a literal. It
		// must stay in sync with that constant.
		//
		// Held as lean copies: these carry the matched value, so they are withheld from
		// output by the formatters' deny-by-default metadata allowlist unless
		// --show-match is set.
		"cluster_members": leanClusterMembers(matches),

		// Reconstruction metadata
		"source":                   "social_media_clustering",
		"reconstruction_algorithm": "profile_clustering_analysis",
		"reconstruction_version":   "1.0",
		"original_file":            primaryMatch.Filename,
		"reconstruction_reason":    analysis.ReconstructionReason,
	}

	// Create the reconstructed match
	reconstructedMatch := detector.Match{
		Text:       consolidatedText,
		Filename:   primaryMatch.Filename,
		LineNumber: primaryMatch.LineNumber, // Use primary match line number
		Type:       "SOCIAL_MEDIA_CLUSTER",
		Confidence: reconstructedConfidence,
		Context:    v.buildClusterContext(matches),
		Metadata:   consolidatedMetadata,
		Validator:  "SOCIAL_MEDIA",
	}

	return reconstructedMatch, nil
}

// leanClusterMembers copies the constituent matches, keeping only what redaction needs
// to locate and mask each real span.
//
// Metadata is dropped — a member's own metadata is not needed to redact it, and
// nesting it would balloon the cluster's map.
//
// What is kept is exactly the redaction contract: Text to locate the span, LineNumber
// plus Context to position it (redactors.ResolveOverlaps needs FullLine to tell two
// same-numbered lines apart), and Type/Confidence/Filename/Validator so the replacement
// is generated and attributed as it would have been without clustering.
func leanClusterMembers(matches []detector.Match) []detector.Match {
	out := make([]detector.Match, 0, len(matches))
	for _, m := range matches {
		out = append(out, detector.Match{
			Text:        m.Text,
			LineNumber:  m.LineNumber,
			Type:        m.Type,
			Confidence:  m.Confidence,
			Filename:    m.Filename,
			Validator:   m.Validator,
			SourceKind:  m.SourceKind,
			StartColumn: m.StartColumn,
			EndColumn:   m.EndColumn,
			Context:     m.Context,
		})
	}
	return out
}

// findPrimaryClusterMatch finds the match with the highest confidence to use as primary
func (v *Validator) findPrimaryClusterMatch(matches []detector.Match) detector.Match {
	if len(matches) == 0 {
		return detector.Match{}
	}

	primaryMatch := matches[0]
	for _, match := range matches[1:] {
		if match.Confidence > primaryMatch.Confidence {
			primaryMatch = match
		}
	}

	return primaryMatch
}

// findPrimaryClusterMatchIndex finds the index of the primary match
func (v *Validator) findPrimaryClusterMatchIndex(matches []detector.Match, primaryMatch detector.Match) int {
	for i, match := range matches {
		if match.Text == primaryMatch.Text && match.LineNumber == primaryMatch.LineNumber {
			return i
		}
	}
	return 0
}

// calculateReconstructedClusterConfidence calculates confidence for reconstructed clusters
func (v *Validator) calculateReconstructedClusterConfidence(matches []detector.Match, analysis SocialMediaClusteringAnalysis) float64 {
	if len(matches) == 0 {
		return 0.0
	}

	// Start with the highest individual confidence
	maxConfidence := 0.0
	for _, match := range matches {
		if match.Confidence > maxConfidence {
			maxConfidence = match.Confidence
		}
	}

	// Apply clustering confidence boost
	clusteringBoost := analysis.Confidence * 0.3 // 30% of clustering confidence

	// Apply cluster type specific boost
	var typeBoost float64
	if boost, exists := v.clusteringConfig.ConfidenceBoosts[analysis.ClusterType]; exists {
		typeBoost = boost
	}

	finalConfidence := maxConfidence + clusteringBoost + typeBoost

	// Cap at maximum confidence
	if finalConfidence > v.clusteringConfig.MaxConfidence {
		finalConfidence = v.clusteringConfig.MaxConfidence
	}

	return finalConfidence
}

// buildConsolidatedClusterText builds consolidated text for the cluster
func (v *Validator) buildConsolidatedClusterText(matches []detector.Match) string {
	if len(matches) == 0 {
		return ""
	}

	if len(matches) == 1 {
		return matches[0].Text
	}

	// Build a summary of the cluster
	platforms := make(map[string][]string)

	for _, match := range matches {
		platform := v.extractPlatformFromMatch(match)
		username := v.extractUsernameFromMatch(match)

		if platform != "" {
			if username != "" {
				platforms[platform] = append(platforms[platform], username)
			} else {
				platforms[platform] = append(platforms[platform], match.Text)
			}
		}
	}

	// Build consolidated text. platforms is a map, so the segment order is
	// randomized run to run; sort the finished segments so the cluster's Text
	// (which becomes the emitted finding's value) is identical across runs.
	// items within a platform are already in the deterministic match order the
	// caller passed in, so only the cross-platform ordering needs sorting here.
	var parts []string
	for platform, items := range platforms {
		if len(items) == 1 {
			parts = append(parts, fmt.Sprintf("%s: %s", platform, items[0]))
		} else {
			parts = append(parts, fmt.Sprintf("%s: %s", platform, strings.Join(items, ", ")))
		}
	}
	sort.Strings(parts)

	return strings.Join(parts, " | ")
}

// buildClusterContext builds context information for the cluster
func (v *Validator) buildClusterContext(matches []detector.Match) detector.ContextInfo {
	if len(matches) == 0 {
		return detector.ContextInfo{}
	}

	// Use the primary match's context as base
	primaryMatch := v.findPrimaryClusterMatch(matches)

	// Return the primary match's context
	// Could be enhanced to combine contexts from all matches
	return primaryMatch.Context
}

// validateReconstructedCluster validates that a reconstructed cluster is valid
func (v *Validator) validateReconstructedCluster(reconstructed detector.Match, originalMatches []detector.Match) error {
	// Check basic fields
	if reconstructed.Text == "" {
		return fmt.Errorf("reconstructed cluster has empty text")
	}

	if reconstructed.Confidence <= 0 {
		return fmt.Errorf("reconstructed cluster has invalid confidence: %.2f", reconstructed.Confidence)
	}

	// Check metadata
	if reconstructed.Metadata == nil {
		return fmt.Errorf("reconstructed cluster missing metadata")
	}

	// Validate required metadata fields
	requiredFields := []string{"platforms", "cluster_type", "original_match_count"}
	for _, field := range requiredFields {
		if _, exists := reconstructed.Metadata[field]; !exists {
			return fmt.Errorf("reconstructed cluster missing required metadata field: %s", field)
		}
	}

	return nil
}

// logClusteringAnalysis logs detailed clustering analysis information
func (v *Validator) logClusteringAnalysis(matches []detector.Match, analysis SocialMediaClusteringAnalysis) {
	if v.observer == nil || v.observer.Debug() == nil {
		return
	}

	v.observer.Debug().LogDetail("socialmedia",
		fmt.Sprintf("Social media clustering analysis for %d matches:", len(matches)))
	v.observer.Debug().LogDetail("socialmedia",
		fmt.Sprintf("  Cluster Type: %s", analysis.ClusterType))
	v.observer.Debug().LogDetail("socialmedia",
		fmt.Sprintf("  Is Profile Cluster: %t", analysis.IsProfileCluster))
	v.observer.Debug().LogDetail("socialmedia",
		fmt.Sprintf("  Confidence: %.2f", analysis.Confidence))
	v.observer.Debug().LogDetail("socialmedia",
		fmt.Sprintf("  Proximity Score: %.2f", analysis.ProximityScore))
	v.observer.Debug().LogDetail("socialmedia",
		fmt.Sprintf("  Platforms: %v", analysis.PlatformGrouping))
	// UserIdentifiers holds usernames extracted from the document, so only the
	// count may be logged (BSC4).
	v.observer.Debug().LogDetail("socialmedia",
		fmt.Sprintf("  User Identifiers: %d [HIDDEN]", len(analysis.UserIdentifiers)))
	v.observer.Debug().LogDetail("socialmedia",
		fmt.Sprintf("  Should Reconstruct: %t", analysis.ShouldReconstruct))
	v.observer.Debug().LogDetail("socialmedia",
		fmt.Sprintf("  Reconstruction Reason: %s", analysis.ReconstructionReason))

	// Log clustering factors
	v.observer.Debug().LogDetail("socialmedia", "  Clustering Factors:")
	for factor, score := range analysis.ClusteringFactors {
		v.observer.Debug().LogDetail("socialmedia",
			fmt.Sprintf("    %s: %.2f", factor, score))
	}
}

// isDebugEnabled checks if debug mode is enabled following the pattern from other validators
func (v *Validator) isDebugEnabled() bool {
	return os.Getenv("FERRET_DEBUG") != ""
}

// getPlatformDisplayName converts platform pattern names to user-friendly display names
func (v *Validator) getPlatformDisplayName(platform string) string {
	// Map platform pattern names to display names
	displayNames := map[string]string{
		"linkedin":               "LINKEDIN",
		"linkedin_patterns":      "LINKEDIN",
		"twitter":                "TWITTER",
		"twitter_patterns":       "TWITTER",
		"github":                 "GITHUB",
		"github_patterns":        "GITHUB",
		"facebook":               "FACEBOOK",
		"facebook_patterns":      "FACEBOOK",
		"instagram":              "INSTAGRAM",
		"instagram_patterns":     "INSTAGRAM",
		"youtube":                "YOUTUBE",
		"youtube_patterns":       "YOUTUBE",
		"tiktok":                 "TIKTOK",
		"tiktok_patterns":        "TIKTOK",
		"discord":                "DISCORD",
		"discord_patterns":       "DISCORD",
		"reddit":                 "REDDIT",
		"reddit_patterns":        "REDDIT",
		"snapchat":               "SNAPCHAT",
		"snapchat_patterns":      "SNAPCHAT",
		"pinterest":              "PINTEREST",
		"pinterest_patterns":     "PINTEREST",
		"twitch":                 "TWITCH",
		"twitch_patterns":        "TWITCH",
		"medium":                 "MEDIUM",
		"medium_patterns":        "MEDIUM",
		"stackoverflow":          "STACKOVERFLOW",
		"stackoverflow_patterns": "STACKOVERFLOW",
		"mastodon":               "MASTODON",
		"mastodon_patterns":      "MASTODON",
		"telegram":               "TELEGRAM",
		"telegram_patterns":      "TELEGRAM",
		"whatsapp":               "WHATSAPP",
		"whatsapp_patterns":      "WHATSAPP",
		"skype":                  "SKYPE",
		"skype_patterns":         "SKYPE",
		"clubhouse":              "CLUBHOUSE",
		"clubhouse_patterns":     "CLUBHOUSE",
	}

	if displayName, exists := displayNames[platform]; exists {
		return displayName
	}

	// Fallback: convert to uppercase and remove _patterns suffix
	displayName := strings.ToUpper(platform)
	displayName = strings.ReplaceAll(displayName, "_PATTERNS", "")
	return displayName
}

// isPartOfEmailAddress checks if a social media match is actually part of an email address
// This prevents false positives where email domain parts are detected as social media handles
// earliestCommentMarker returns the byte offset of the first code-comment marker
// in lowerLine, or -1 if there is none.
//
// A "//" that is part of a URL scheme ("https://", "s3://") is NOT a comment
// marker: skipping those is what stops a link on the line from discarding an
// unrelated handle. The scheme test is "the // is immediately preceded by ':'",
// which is what every URL scheme looks like and what no line comment looks like.
func earliestCommentMarker(lowerLine string) int {
	best := -1
	consider := func(idx int) {
		if idx >= 0 && (best < 0 || idx < best) {
			best = idx
		}
	}

	for from := 0; ; {
		i := strings.Index(lowerLine[from:], "//")
		if i < 0 {
			break
		}
		i += from
		if i == 0 || lowerLine[i-1] != ':' { // ':' => URL scheme, not a comment
			consider(i)
			break
		}
		from = i + 2
	}

	consider(strings.Index(lowerLine, "/*"))
	consider(strings.Index(lowerLine, "*/"))
	return best
}

func (v *Validator) isPartOfEmailAddress(match, line string) bool {
	// This is specifically designed to catch cases where Twitter handle patterns (@username)
	// match the domain part of email addresses (e.g., @example from user@example.com)

	// Only check for @ handles that could be confused with email domains
	if !strings.HasPrefix(match, "@") {
		return false
	}

	// Extract the domain part (without @)
	domainPart := match[1:]

	// Look for email patterns in the line that contain this domain part
	// Pattern: word characters + @ + our domain part + . + domain extension
	emailPattern := `\b[A-Za-z0-9._%+-]+@` + regexp.QuoteMeta(domainPart) + `\.[A-Za-z]{2,}\b`
	emailRegex := regexp.MustCompile(emailPattern)

	// If we find a complete email address that contains our match, it's a false positive
	if emailRegex.MatchString(line) {
		// Log the filtering for debugging. Neither the handle nor the line may be
		// logged (BSC4): the line is whole-document content and routinely carries
		// other sensitive values. The reason plus lengths is enough to debug.
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia",
				fmt.Sprintf("Filtered social media false positive: handle [HIDDEN] (len=%d) is part of an email address in line [HIDDEN] (len=%d)",
					len(match), len(line)))
		}
		return true
	}

	return false
}

// isFalsePositiveHandle checks for common false positive patterns that shouldn't be detected as social media.
// matchOffset is the byte offset of match within line (from FindAllStringIndex),
// used for the immediately-following-character check without an extra rescan.
func (v *Validator) isFalsePositiveHandle(match, line string, matchOffset int) bool {
	if !strings.HasPrefix(match, "@") {
		return false
	}

	username := match[1:]
	lineLower := strings.ToLower(line)

	// Documentation and code annotation patterns
	docPatterns := []string{
		"param", "return", "author", "since", "version", "deprecated", "override",
		"todo", "fixme", "hack", "note", "see", "link", "throws", "exception",
		"example", "code", "pre", "post", "invariant", "requires", "ensures",
		"suppress", "nullable", "nonnull", "inject", "autowired", "component",
		"service", "repository", "controller", "entity", "table", "column",
	}

	usernameLower := strings.ToLower(username)
	for _, pattern := range docPatterns {
		if usernameLower != pattern {
			continue
		}
		// The word alone is not evidence. Every one of these 34 is also a plausible
		// account name, and without a position check this branch suppressed the handle
		// in EVERY file type and every context -- including unambiguous prose, where a
		// bare "@author" can only be somebody's account (#484).
		//
		// Measured before this gate, two prose lines per word in a .txt file:
		// 0 of 16 reported, while four identically-shaped controls whose names are not
		// on the list reported 4 of 4. A suppressed finding is a cleartext leak, because
		// only reported findings reach the redactor, and the suppression was silent --
		// "No matches found.", exit 0, and no redacted file at all.
		//
		// A recall hunt confirmed the cost is real rather than theoretical: `@yields`,
		// one of the words a proposed extension to this list would have added, is a
		// GitHub account credited in the `debug` package's CHANGELOG in the same
		// credit-line shape as roughly twenty other real handles in that same file.
		if !isAtAnnotationPosition(line, matchOffset) {
			continue
		}
		// The annotation keyword comes from the tool-owned docPatterns list
		// above, not from the document, so naming it discloses nothing. The
		// match and the line must still be masked (BSC4).
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia",
				fmt.Sprintf("Filtered documentation annotation %q: handle [HIDDEN] (len=%d) in line [HIDDEN] (len=%d)",
					pattern, len(match), len(line)))
		}
		return true
	}

	// Code comment context (// @something or /* @something).
	//
	// The comment marker must appear BEFORE the handle to be commenting on it. The
	// previous form asked only whether the line contained "//" anywhere, which is
	// true of every line carrying a URL ("https://") — so a handle in ordinary
	// prose alongside a link was discarded:
	//
	//	"Follow @sarah_devops - details at https://example.com/team"
	//
	// A comment marker to the RIGHT of the handle says nothing about it.
	if idx := earliestCommentMarker(lineLower); idx >= 0 && matchOffset >= 0 && idx < matchOffset {
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia",
				fmt.Sprintf("Filtered code comment annotation: handle [HIDDEN] (len=%d) in line [HIDDEN] (len=%d)",
					len(match), len(line)))
		}
		return true
	}

	// Invalid Twitter handle patterns
	// Twitter handles cannot start with numbers, underscores, or be too short
	if len(username) < 2 || strings.HasPrefix(username, "_") || reLeadingDigit.MatchString(username) {
		if v.observer != nil && v.observer.Debug() != nil {
			v.observer.Debug().LogDetail("socialmedia",
				fmt.Sprintf("Filtered invalid handle format: handle [HIDDEN] (len=%d) in line [HIDDEN] (len=%d)",
					len(match), len(line)))
		}
		return true
	}

	// Partial domain matches (e.g., @my from contact@my-company.com) and federated
	// addresses (@user@mastodon.social).
	//
	// This is where the trailing half of the handle pattern's intent lives. The
	// config pattern originally spelled it as a lookahead, (?!@|\.[a-zA-Z]), which
	// RE2 cannot express — so the check has to happen here. '@' covers the
	// federated form: a bare @user@instance is a Mastodon-style address, and the
	// mastodon patterns claim the URL forms of it, so emitting the leading @user as
	// a Twitter handle would be both wrong and a duplicate span.
	matchIndex := matchOffset
	if matchIndex >= 0 && matchIndex+len(match) < len(line) {
		nextChar := line[matchIndex+len(match)]
		if nextChar == '-' || nextChar == '.' || nextChar == '@' {
			if v.observer != nil && v.observer.Debug() != nil {
				v.observer.Debug().LogDetail("socialmedia",
					fmt.Sprintf("Filtered partial domain match (followed by %q): handle [HIDDEN] (len=%d) in line [HIDDEN] (len=%d)",
						string(nextChar), len(match), len(line)))
			}
			return true
		}
	}

	return false
}
