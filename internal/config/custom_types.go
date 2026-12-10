// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode"

	"github.com/awslabs/ferret-scan/v2/internal/checksum"
	"gopkg.in/yaml.v3"
)

// This file is step 2 of #1150: the loader for the top-level `custom_types:` list that
// docs/proposals/CUSTOM_DATA_TYPES.md section 3 decides. It parses and validates the
// declarations and nothing else. No validator reads them yet (step 3), so a config with a
// valid `custom_types:` section scans exactly as it did before.
//
// Every violation of the section 3 table is a load error, never a warning: a partial
// definition is wrong detection, so a declaration the loader cannot honour in full is
// refused. The error is the typed *CustomTypesError, so loadConfiguration can exit 1 for
// this class even for a config file it discovered (where any other load error falls back
// to the defaults with a warning).
//
// One thing the note asks of this step is NOT done here: "examples run through the full
// rules on every load". Running an example needs the step 3 matcher (keyword gate,
// checksum, decimal-fraction guard). This loader checks the examples' shape (at least one
// `match` and one `no_match`, at most 32 each, strings only) and leaves the run to step 3.

// Caps from the design note, section 3, and from #1120 ("64 types plus the per-field
// caps"). They are load errors, never clamped.
const (
	maxCustomTypes        = 64
	maxCustomPatterns     = 16
	maxCustomPatternBytes = 1024
	maxCustomKeywords     = 64
	maxCustomExamples     = 32
)

// Keyword modes. KeywordModeNone is the resolved value for a type that declares no
// keywords at all; it is accepted only when every pattern passes the anchor rule.
const (
	KeywordModeRequire = "require"
	KeywordModeBoost   = "boost"
	KeywordModeNone    = "none"
)

// Hook behaviours of a custom type.
const (
	PrecommitBlock  = "block"
	PrecommitReport = "report"
)

// minAnchorLetters is the anchor rule's threshold: a pattern whose every match carries
// fewer literal letters than this cannot keep itself quiet and needs a keyword gate.
const minAnchorLetters = 2

// customTypeNamePattern is the shape of a custom type name (note section 3).
var customTypeNamePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{2,63}$`)

// CustomType is one validated declaration. Every field holds the value the author wrote,
// except KeywordMode and Precommit, which hold the default when the author left them out.
type CustomType struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	Patterns    []string `yaml:"patterns"`
	Keywords    []string `yaml:"keywords,omitempty"`
	// KeywordMode is "require", "boost" or "none" (no keywords declared).
	KeywordMode string `yaml:"keyword_mode,omitempty"`
	Checksum    string `yaml:"checksum,omitempty"`
	Confidence  int    `yaml:"confidence"`
	// ConfidenceUnlabelled is set only with KeywordMode "boost".
	ConfidenceUnlabelled int `yaml:"confidence_unlabelled,omitempty"`
	// Precommit is "block" (the default) or "report".
	Precommit string `yaml:"precommit,omitempty"`
	// ExamplesMatch and ExamplesNoMatch are the declared examples. They are validated for
	// shape only; step 3 runs them.
	ExamplesMatch   []string `yaml:"-"`
	ExamplesNoMatch []string `yaml:"-"`
}

// CustomTypeList is the decoded `custom_types:` section. It decodes itself, so the whole
// section is validated in one pass and reported together; see UnmarshalYAML.
type CustomTypeList []CustomType

// CustomTypeProblem is one violated rule: which declaration, which field, and why.
type CustomTypeProblem struct {
	// Index is the position of the declaration in the list, or -1 for a problem with the
	// section itself.
	Index int
	// Type is the declared name, empty when the declaration has no readable name.
	Type    string
	Field   string
	Message string
}

// CustomTypesError is the typed load error for the `custom_types:` section. It lists every
// problem found, in declaration order, naming the type and the field of each.
type CustomTypesError struct {
	Problems []CustomTypeProblem
}

func (e *CustomTypesError) Error() string {
	var b strings.Builder
	b.WriteString("invalid custom_types:")
	for _, p := range e.Problems {
		b.WriteString("\n  ")
		switch {
		case p.Index < 0:
			b.WriteString("custom_types")
		case p.Type != "":
			fmt.Fprintf(&b, "custom_types[%d] %s", p.Index, p.Type)
		default:
			fmt.Fprintf(&b, "custom_types[%d]", p.Index)
		}
		if p.Field != "" {
			fmt.Fprintf(&b, ", field %q", p.Field)
		}
		b.WriteString(": ")
		b.WriteString(p.Message)
	}
	return b.String()
}

// AsCustomTypesError returns the *CustomTypesError inside err, if there is one.
func AsCustomTypesError(err error) (*CustomTypesError, bool) {
	var cte *CustomTypesError
	if errors.As(err, &cte) {
		return cte, true
	}
	return nil, false
}

// LoadConfigFailLoud is LoadConfigOrDefault for the auto-discovery path, with one
// difference: a rejected `custom_types:` section is returned instead of being swallowed
// into the defaults. A fall-back would silently drop the user's type, and the note
// (section 7) makes that an exit 1 in every mode. Every other load error behaves as it
// does in LoadConfigOrDefault.
func LoadConfigFailLoud(configFile string) (*Config, error) {
	path := configFile
	if path == "" {
		path = FindConfigFile()
	}
	cfg, err := LoadConfig(path)
	if err == nil {
		return cfg, nil
	}
	if cte, ok := AsCustomTypesError(err); ok {
		return nil, fmt.Errorf("config %q: %w", path, cte)
	}
	// Not ours: the existing best-effort path warns and falls back to the defaults.
	return LoadConfigOrDefault(path), nil
}

// customTypeFields is the closed set of keys of a declaration. Any other key is a load
// error (the lenient collectUnknownKeys warning is not enough here).
var customTypeFields = setOf(customTypeFieldNames...)

// customTypeFieldNames lists the keys in the order the error message shows them.
var customTypeFieldNames = []string{"name", "description", "patterns", "keywords", "keyword_mode",
	"checksum", "confidence", "confidence_unlabelled", "precommit", "examples"}

// UnmarshalYAML validates the section as it decodes it.
func (l *CustomTypeList) UnmarshalYAML(node *yaml.Node) error {
	n := resolveAlias(node)
	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		*l = nil
		return nil
	}
	errs := &CustomTypesError{}
	if n.Kind != yaml.SequenceNode {
		errs.add(-1, "", "", "must be a list of declarations")
		return errs
	}
	if len(n.Content) > maxCustomTypes {
		errs.add(-1, "", "", fmt.Sprintf("has %d declarations, the limit is %d", len(n.Content), maxCustomTypes))
	}

	out := make(CustomTypeList, 0, len(n.Content))
	firstIndex := map[string]int{}
	for i, entry := range n.Content {
		ct := parseCustomType(i, entry, errs)
		if ct.Name != "" {
			if first, dup := firstIndex[ct.Name]; dup {
				errs.add(i, ct.Name, "name", fmt.Sprintf("duplicates custom_types[%d]", first))
			} else {
				firstIndex[ct.Name] = i
			}
		}
		out = append(out, ct)
	}
	if len(errs.Problems) > 0 {
		return errs
	}
	if len(out) == 0 {
		*l = nil
		return nil
	}
	*l = out
	return nil
}

func (e *CustomTypesError) add(index int, typ, field, msg string) {
	e.Problems = append(e.Problems, CustomTypeProblem{Index: index, Type: typ, Field: field, Message: msg})
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// parseCustomType validates one declaration, recording every problem in errs.
func parseCustomType(idx int, node *yaml.Node, errs *CustomTypesError) CustomType {
	var ct CustomType
	n := resolveAlias(node)
	label := ""
	add := func(field, msg string) { errs.add(idx, label, field, msg) }

	if n == nil || n.Kind != yaml.MappingNode {
		add("", "must be a mapping with the fields name, description, patterns, ...")
		return ct
	}

	// Collect the keys first: duplicates and unknown keys are errors, and the order of
	// the checks below must not depend on the order the author wrote the keys in.
	fields := map[string]*yaml.Node{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == "name" {
			// So a message about any other key can already name the type.
			if s, ok := stringValue(n.Content[i+1]); ok {
				label = s
			}
		}
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key := n.Content[i].Value
		switch {
		case !customTypeFields[key]:
			add(key, "unknown key (allowed: "+strings.Join(customTypeFieldNames, ", ")+")")
		case fields[key] != nil:
			add(key, "is set more than once")
		default:
			fields[key] = n.Content[i+1]
		}
	}

	// name first, so every later message can name the type.
	if v, ok := fields["name"]; !ok {
		add("name", "is required")
	} else if s, ok := stringValue(v); !ok {
		add("name", "must be a string")
	} else {
		label = s
		ct.Name = s
		if msg := checkCustomTypeName(s); msg != "" {
			add("name", msg)
		}
	}

	if v, ok := fields["description"]; !ok {
		add("description", "is required")
	} else if s, ok := stringValue(v); !ok {
		add("description", "must be a string")
	} else if strings.TrimSpace(s) == "" {
		add("description", "must not be empty")
	} else {
		ct.Description = s
	}

	anyUnanchored := parseCustomPatterns(fields["patterns"], &ct, add)

	if v, ok := fields["keywords"]; ok {
		ct.Keywords = stringList(v, "keywords", maxCustomKeywords, 0, add)
	}

	mode := ""
	if v, ok := fields["keyword_mode"]; ok {
		s, isStr := stringValue(v)
		switch {
		case !isStr:
			add("keyword_mode", "must be a string")
		case s != KeywordModeRequire && s != KeywordModeBoost:
			add("keyword_mode", fmt.Sprintf("is %q, want %q or %q", s, KeywordModeRequire, KeywordModeBoost))
		default:
			mode = s
		}
	}

	if v, ok := fields["checksum"]; ok {
		s, isStr := stringValue(v)
		if !isStr {
			add("checksum", "must be a string")
		} else if _, known := checksum.Lookup(s); !known {
			add("checksum", fmt.Sprintf("is %q, want one of %s", s, strings.Join(checksum.Names(), ", ")))
		} else {
			ct.Checksum = s
		}
	}

	conf, confOK := intField(fields["confidence"], "confidence", true, add)
	if confOK {
		ct.Confidence = conf
	}
	unl, unlSet := intField(fields["confidence_unlabelled"], "confidence_unlabelled", false, add)

	ct.Precommit = PrecommitBlock
	if v, ok := fields["precommit"]; ok {
		s, isStr := stringValue(v)
		switch {
		case !isStr:
			add("precommit", "must be a string")
		case s != PrecommitBlock && s != PrecommitReport:
			add("precommit", fmt.Sprintf("is %q, want %q or %q", s, PrecommitBlock, PrecommitReport))
		default:
			ct.Precommit = s
		}
	}

	parseCustomExamples(fields["examples"], &ct, add)

	// Rules that tie several fields together.
	hasKeywords := len(ct.Keywords) > 0
	switch {
	case mode != "" && !hasKeywords:
		add("keywords", fmt.Sprintf("must list at least one phrase when keyword_mode is %q", mode))
	}
	switch mode {
	case KeywordModeBoost:
		// A boost emits the unlabelled match at confidence_unlabelled. On a pattern that fails the
		// anchor rule that is the flood the rule exists to stop (note section 3: 430 matches, 0
		// of them from a keyword gate), so it is refused rather than silently forced to require.
		if anyUnanchored {
			add("keyword_mode", "boost is not allowed when a pattern has fewer than 2 literal letters per match; use require")
		}
		switch {
		case !unlSet:
			add("confidence_unlabelled", "is required with keyword_mode boost")
		case confOK && unl >= conf:
			add("confidence_unlabelled", fmt.Sprintf("is %d, must be below confidence (%d)", unl, conf))
		}
		ct.KeywordMode = KeywordModeBoost
		ct.ConfidenceUnlabelled = unl
	case KeywordModeRequire:
		if unlSet {
			add("confidence_unlabelled", "is only allowed with keyword_mode boost")
		}
		ct.KeywordMode = KeywordModeRequire
	default:
		// No mode written. Keywords alone mean the keyword is required (the quiet choice, and the
		// only one the anchor rule allows on an unanchored pattern); no keywords means no gate.
		if unlSet {
			add("confidence_unlabelled", "is only allowed with keyword_mode boost")
		}
		if hasKeywords {
			ct.KeywordMode = KeywordModeRequire
		} else {
			ct.KeywordMode = KeywordModeNone
			if anyUnanchored {
				add("keywords", "is required: a pattern with fewer than 2 literal letters per match needs keywords and keyword_mode require")
			}
		}
	}
	return ct
}

// checkCustomTypeName returns the reason a name is refused, or "".
func checkCustomTypeName(s string) string {
	if strings.EqualFold(s, "all") {
		return fmt.Sprintf("%q is reserved (it is the value of --checks that selects every check)", s)
	}
	if !customTypeNamePattern.MatchString(s) {
		return fmt.Sprintf("%q does not match %s", s, customTypeNamePattern.String())
	}
	switch {
	case s == "CUSTOM_TYPES":
		return fmt.Sprintf("%q is the name of the check that runs custom types", s)
	case reservedDetectionTypes[s]:
		return fmt.Sprintf("%q is a built-in detection type", s)
	case validCheckNames[s]:
		return fmt.Sprintf("%q is a built-in check name", s)
	case reservedSocialDisplayNames[s]:
		return fmt.Sprintf("%q is a social media platform name", s)
	}
	return ""
}

// parseCustomPatterns checks the patterns field and reports whether any pattern fails the
// anchor rule.
func parseCustomPatterns(v *yaml.Node, ct *CustomType, add func(field, msg string)) (anyUnanchored bool) {
	if v == nil {
		add("patterns", "is required")
		return false
	}
	items := resolveAlias(v)
	if items.Kind != yaml.SequenceNode {
		add("patterns", "must be a list of regular expressions")
		return false
	}
	if len(items.Content) == 0 {
		add("patterns", "must list at least one pattern")
		return false
	}
	if len(items.Content) > maxCustomPatterns {
		add("patterns", fmt.Sprintf("has %d patterns, the limit is %d", len(items.Content), maxCustomPatterns))
	}
	for i, it := range items.Content {
		s, ok := stringValue(it)
		switch {
		case !ok:
			add("patterns", fmt.Sprintf("pattern %d is not a string", i))
			continue
		case s == "":
			add("patterns", fmt.Sprintf("pattern %d is empty", i))
			continue
		case len(s) > maxCustomPatternBytes:
			add("patterns", fmt.Sprintf("pattern %d is %d bytes, the limit is %d", i, len(s), maxCustomPatternBytes))
			continue
		}
		letters, err := CustomPatternAnchorLetters(s)
		if err != nil {
			add("patterns", fmt.Sprintf("pattern %d does not compile: %v", i, err))
			continue
		}
		if letters < minAnchorLetters {
			anyUnanchored = true
		}
		ct.Patterns = append(ct.Patterns, s)
	}
	return anyUnanchored
}

// parseCustomExamples checks the shape of the examples field. It does not run them.
func parseCustomExamples(v *yaml.Node, ct *CustomType, add func(field, msg string)) {
	if v == nil {
		add("examples", "is required, with at least one match and one no_match")
		return
	}
	m := resolveAlias(v)
	if m.Kind != yaml.MappingNode {
		add("examples", "must be a mapping with the keys match and no_match")
		return
	}
	var match, noMatch *yaml.Node
	for i := 0; i+1 < len(m.Content); i += 2 {
		switch key := m.Content[i].Value; key {
		case "match":
			if match != nil {
				add("examples", "match is set more than once")
			}
			match = m.Content[i+1]
		case "no_match":
			if noMatch != nil {
				add("examples", "no_match is set more than once")
			}
			noMatch = m.Content[i+1]
		default:
			add("examples", fmt.Sprintf("unknown key %q (allowed: match, no_match)", key))
		}
	}
	if match == nil {
		add("examples", "match is required")
	} else {
		ct.ExamplesMatch = stringList(match, "examples", maxCustomExamples, 1, func(_, msg string) { add("examples", "match: "+msg) })
	}
	if noMatch == nil {
		add("examples", "no_match is required")
	} else {
		ct.ExamplesNoMatch = stringList(noMatch, "examples", maxCustomExamples, 1, func(_, msg string) { add("examples", "no_match: "+msg) })
	}
}

// stringList decodes a list of strings with an upper and a lower bound on its length.
func stringList(v *yaml.Node, field string, max, min int, add func(field, msg string)) []string {
	n := resolveAlias(v)
	if n.Kind != yaml.SequenceNode {
		add(field, "must be a list of strings")
		return nil
	}
	if len(n.Content) > max {
		add(field, fmt.Sprintf("has %d entries, the limit is %d", len(n.Content), max))
	}
	if len(n.Content) < min {
		add(field, fmt.Sprintf("needs at least %d", min))
	}
	out := make([]string, 0, len(n.Content))
	for i, it := range n.Content {
		s, ok := stringValue(it)
		if !ok {
			add(field, fmt.Sprintf("entry %d is not a string", i))
			continue
		}
		if field == "keywords" && strings.TrimSpace(s) == "" {
			add(field, fmt.Sprintf("entry %d is empty", i))
			continue
		}
		out = append(out, s)
	}
	return out
}

// intField decodes an integer in 1..100. ok is false when the field is absent (after
// reporting it when required) or invalid.
func intField(v *yaml.Node, field string, required bool, add func(field, msg string)) (int, bool) {
	if v == nil {
		if required {
			add(field, "is required (an integer from 1 to 100)")
		}
		return 0, false
	}
	n := resolveAlias(v)
	var x int
	if n.Kind != yaml.ScalarNode || n.Tag != "!!int" || n.Decode(&x) != nil {
		add(field, "must be an integer from 1 to 100")
		return 0, false
	}
	if x < 1 || x > 100 {
		add(field, fmt.Sprintf("is %d, must be from 1 to 100", x))
		return 0, false
	}
	return x, true
}

// stringValue returns the text of a YAML string scalar. A number, bool or null is not a
// string: `name: 123` must not load as the name "123".
func stringValue(v *yaml.Node) (string, bool) {
	n := resolveAlias(v)
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return "", false
	}
	return n.Value, true
}

// CustomPatternAnchorLetters is the anchor rule of the design note (section 3): the
// smallest number of literal letters any match of the pattern carries, computed on the
// regexp/syntax tree. Literal letters count (with or without (?i): the flag changes which
// text matches, not how many letters the pattern spells out), a class or "." counts 0,
// a concatenation sums, an alternation takes the minimum, "+" counts its operand once,
// "*" and "?" count 0, and a bounded repeat {n,m} counts n times its operand. It returns
// the compile error for a pattern RE2 rejects.
func CustomPatternAnchorLetters(pattern string) (int, error) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return 0, err
	}
	// The engine's own compile is the final word on what RE2 accepts (size limits,
	// repeat counts).
	if _, err := regexp.Compile(pattern); err != nil {
		return 0, err
	}
	return minLiteralLetters(re), nil
}

func minLiteralLetters(re *syntax.Regexp) int {
	switch re.Op {
	case syntax.OpLiteral:
		n := 0
		for _, r := range re.Rune {
			if unicode.IsLetter(r) {
				n++
			}
		}
		return n
	case syntax.OpConcat:
		sum := 0
		for _, s := range re.Sub {
			sum += minLiteralLetters(s)
		}
		return sum
	case syntax.OpAlternate:
		best := -1
		for _, s := range re.Sub {
			if c := minLiteralLetters(s); best < 0 || c < best {
				best = c
			}
		}
		if best < 0 {
			return 0
		}
		return best
	case syntax.OpCapture:
		return minLiteralLetters(re.Sub[0])
	case syntax.OpPlus:
		return minLiteralLetters(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min * minLiteralLetters(re.Sub[0])
	}
	// Classes, any-char, star, quest, anchors, empty match.
	return 0
}

// reservedDetectionTypes mirrors core.KnownTypes(). It is a copy because internal/config
// cannot import internal/core (core imports config). custom_types_reserved_test.go, an
// external test package, fails when the two differ.
var reservedDetectionTypes = setOf(
	"ABA_ROUTING", "ALIBABA_ARN", "AMERICAN_EXPRESS", "AOL", "API_KEY_OR_SECRET", "APPLE_CORPORATE",
	"APPLICATION_INFO", "AR_CUIL", "ATLASSIAN", "AUDIO_ARTIST_IDENTITY", "AUDIO_CONTACT_INFO",
	"AUDIO_LOCATION_INFO", "AUDIO_METADATA", "AUTHOR_INFO", "AU_ABN", "AU_ACN", "AU_TFN",
	"AWS_ACCESS_KEY", "AWS_ARN", "AWS_SECRET_ACCESS_KEY", "AZURE_RESOURCE_ID", "BE_NRN", "BG_EGN",
	"BR_CPF", "BUSINESS", "CARD_SECURITY_CODE", "CARD_TRACK_DATA", "CA_SIN", "CERTIFICATE",
	"CHI_NUMBER", "CH_AHV", "CLOUD_RESOURCE_ID", "CL_RUT", "CN_RESIDENT_ID", "COMPANY_INFO",
	"CREDIT_CARD", "CUSTOM_PROPERTY", "DATE_OF_BIRTH", "DEA_NUMBER", "DEVICE_INFO", "DE_STEUER_ID",
	"DINERS_CLUB", "DISCOVER", "DISPOSABLE", "DK_CPR", "DOCKER_TOKEN", "DOCUMENT_COMMENTS",
	"DOCUMENT_DESCRIPTION", "DOCUMENT_KEYWORDS", "DOCUMENT_METADATA", "DRIVERS_LICENSE",
	"EDUCATIONAL", "EE_ISIKUKOOD", "EMAIL", "ES_DNI", "ES_NIE", "FASTMAIL", "FI_HETU", "FR_NIR",
	"GB_NINO", "GCP_RESOURCE_NAME", "GITHUB", "GITHUB_TOKEN", "GITLAB", "GITLAB_TOKEN", "GMAIL",
	"GOOGLE_CLOUD_API_KEY", "GOOGLE_WORKSPACE", "GOVERNMENT", "GPS", "HK_HKID", "HR_OIB", "IBAN",
	"IBM_CRN", "ICLOUD", "ID_NIK", "IMAGE_METADATA", "INSURANCE_MEMBER_ID", "INTELLECTUAL_PROPERTY",
	"IN_AADHAAR", "IN_EPIC", "IN_GSTIN", "IN_PAN", "IP_ADDRESS", "ITIN", "IT_CODICE_FISCALE", "JCB",
	"JP_MY_NUMBER", "JWT_TOKEN", "KR_RRN", "LAST_MODIFIED_BY", "MAESTRO", "MAIL_RU", "MANAGER_INFO",
	"MASTERCARD", "MEDICARE_MBI", "METADATA", "MICROSOFT_365", "MRN", "MX_CURP", "MX_RFC",
	"MY_MYKAD", "NHS_NUMBER", "NL_BSN", "NO_FNR", "NPI", "NZ_IRD", "OCI_OCID", "OTPAUTH_URI",
	"OTP_SECRET", "OUTLOOK", "PASSPORT", "PERSON_NAME", "PGP_PRIVATE_KEY", "PHONE", "PK_CNIC",
	"PL_PESEL", "PO_BOX", "PROTONMAIL", "RECOVERY_CODES", "RO_CNP", "SALESFORCE", "SE_PERSONNUMMER",
	"SG_NRIC_FIN", "SLACK", "SLACK_TOKEN", "SOCIAL_MEDIA_CLUSTER", "SOFTWARE_USER_PATH",
	"SSH_PRIVATE_KEY", "SSN", "STRIPE_API_KEY", "SWIFT_BIC", "TEMPLATE_INFO", "TH_NATIONAL_ID",
	"TR_KIMLIK", "TUTANOTA", "TW_NATIONAL_ID", "UNIONPAY", "US_BANK_ACCOUNT", "US_MILITARY_ADDRESS",
	"US_RURAL_ROUTE", "US_STREET_ADDRESS", "VIDEO_CREATOR_INFO", "VIDEO_DEVICE_INFO",
	"VIDEO_METADATA", "VIN", "VISA", "YAHOO", "YANDEX", "ZOHO",
)

// reservedSocialDisplayNames mirrors the display names of the social media validator
// (getPlatformDisplayName). The same guard test compares it with that source.
var reservedSocialDisplayNames = setOf(
	"LINKEDIN", "TWITTER", "GITHUB", "FACEBOOK", "INSTAGRAM", "YOUTUBE", "TIKTOK", "DISCORD",
	"REDDIT", "SNAPCHAT", "PINTEREST", "TWITCH", "MEDIUM", "STACKOVERFLOW", "MASTODON", "TELEGRAM",
	"WHATSAPP", "SKYPE", "CLUBHOUSE",
)

func setOf(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}
