// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import (
	"strings"
	"testing"
	"time"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/perfguard"
	"github.com/awslabs/ferret-scan/v2/internal/validators/address"
	"github.com/awslabs/ferret-scan/v2/internal/validators/bankaccount"
	"github.com/awslabs/ferret-scan/v2/internal/validators/cloudresources"
	"github.com/awslabs/ferret-scan/v2/internal/validators/creditcard"
	"github.com/awslabs/ferret-scan/v2/internal/validators/dob"
	"github.com/awslabs/ferret-scan/v2/internal/validators/driverslicense"
	"github.com/awslabs/ferret-scan/v2/internal/validators/email"
	"github.com/awslabs/ferret-scan/v2/internal/validators/intellectualproperty"
	"github.com/awslabs/ferret-scan/v2/internal/validators/ipaddress"
	"github.com/awslabs/ferret-scan/v2/internal/validators/medicalid"
	"github.com/awslabs/ferret-scan/v2/internal/validators/nationalid"
	"github.com/awslabs/ferret-scan/v2/internal/validators/otp"
	"github.com/awslabs/ferret-scan/v2/internal/validators/passport"
	"github.com/awslabs/ferret-scan/v2/internal/validators/personname"
	"github.com/awslabs/ferret-scan/v2/internal/validators/phone"
	"github.com/awslabs/ferret-scan/v2/internal/validators/secrets"
	"github.com/awslabs/ferret-scan/v2/internal/validators/ssn"
	"github.com/awslabs/ferret-scan/v2/internal/validators/vin"
)

// This file is the second half of the Phase 0 regression net (the first being
// the golden snapshots): a COMPLEXITY guard. The v2 audit found that ~12 of 13
// validators shared an O(n^2) per-line rescan pattern, fixed ad hoc. As the
// consolidation introduces a shared scanning primitive (Move C), there is a real
// risk of reintroducing quadratic behavior. These tests assert that each
// validator's runtime grows roughly LINEARLY with input size on a dense,
// match-bearing input — so a regression to O(n^2) fails loudly here instead of
// silently becoming a DoS vector in production.
//
// The assertion is deliberately loose (it allows a large constant-factor and
// GC/scheduler noise) because we are catching algorithmic class changes
// (linear -> quadratic), not micro-benchmarking. A 10x input that takes ~10x
// time passes; one that takes ~100x fails.

// validatorUnderTest is the minimal shape every validator exposes.
type validatorUnderTest interface {
	ValidateContent(content string, originalPath string) ([]detector.Match, error)
}

// complexityTargets are validators driven directly (bypassing the bridge stack)
// so the timing reflects the validator's own scanning cost, not orchestration.
// Each builder returns a fresh validator and a single-line unit of input that
// the validator will scan densely.
//
// A target supplies its input EITHER as `unit` (repeated verbatim) or as `gen`
// (called with 0..reps-1 to emit a distinct value per repetition). Prefer `gen`:
// complexity_generators_test.go documents why identical repeats can silently
// defeat this whole guard. `unit` is kept for the validators whose per-match cost
// does not depend on value distinctness.
var complexityTargets = []struct {
	name string
	new  func() validatorUnderTest
	unit string // one "row" of input; repeated to scale size (mutually exclusive with gen)
	// gen builds repetition i. Use when the validator dedups candidates, so
	// repeating one value would pin the match count flat as the input grows.
	gen       func(i int) string
	threshold time.Duration
	// minMatches, when > 0, is the floor asserted at BOTH measured sizes. It is
	// what makes the timing numbers mean something: see TestValidatorComplexityIsSubQuadratic.
	minMatches int
	// wantMatchGrowth requires the big input to yield strictly more matches than
	// the base input. Set for targets whose per-match cost is the thing under
	// test; leave false where the validator legitimately consolidates.
	wantMatchGrowth bool
	// baseReps overrides the default base repetition count. Needed when a target
	// has to land on a particular side of an internal size/count cap for the two
	// measurements to exercise the SAME code path (see socialmedia).
	baseReps int
}{
	{
		name: "ssn",
		new:  func() validatorUnderTest { return ssn.NewValidator() },
		// Dense near-SSN tokens on one line stress the per-match context rescan.
		unit:            "ssn 449-87-4100 and 555-12-3456 and 111-22-3333 ",
		minMatches:      800,
		wantMatchGrowth: true,
		threshold:       5 * time.Second,
	},
	{
		name: "ipaddress",
		new:  func() validatorUnderTest { return ipaddress.NewValidator() },
		// The old unit ("203.0.113.42 / 10.0.0.5 / 192.168.1.1 / 8.8.8.8") produced
		// ZERO matches: TEST-NET-3, RFC1918 and the well-known public resolver are
		// all vetoed, so this subtest timed the reject path and asserted nothing.
		// genPublicIP emits distinct routable addresses that survive the vetoes.
		gen:             genPublicIP,
		threshold:       5 * time.Second,
		minMatches:      500,
		wantMatchGrowth: true,
	},
	{
		name:            "email",
		new:             func() validatorUnderTest { return email.NewValidator() },
		unit:            "mail a@b.com x@y.org user@example.net admin@corp.co ",
		minMatches:      1000,
		wantMatchGrowth: true,
		threshold:       5 * time.Second,
	},
	{
		name: "phone",
		new:  func() validatorUnderTest { return phone.NewValidator() },
		// The old unit repeated three numbers, so per-line dedup pinned the match
		// count at 3 at EVERY size: the per-match cost never grew and a quadratic
		// per-match path would have measured as linear.
		gen:             genPhone,
		threshold:       5 * time.Second,
		minMatches:      500,
		wantMatchGrowth: true,
	},
	{
		name:            "creditcard",
		new:             func() validatorUnderTest { return creditcard.NewValidator() },
		unit:            "card 4532015112830366 5425233430109903 374245455400126 ",
		minMatches:      800,
		wantMatchGrowth: true,
		threshold:       5 * time.Second,
	},
	{
		// #905's card frames on one dense line: a keyboard-wedge Track 1 + Track 2 pair and a tag 57
		// value inside TLV, six findings per repetition (each frame and its PAN). The frame
		// matchers run at every '^', '=' and "57" on the line, so a per-frame rescan of the line
		// would show here.
		name: "creditcard_frames",
		new:  func() validatorUnderTest { return creditcard.NewValidator() },
		unit: "%B4532015112830366^PUBLIC/JOHN Q^2812101000000000000?;4532015112830366=2812101000000000? " +
			"5713" + "4532015112830366D28121010000000000000F ",
		minMatches:      1200,
		wantMatchGrowth: true,
		threshold:       5 * time.Second,
	},
	{
		// #905's labelled security codes on one dense line, each beside a card: a code's own work
		// (its label match, the line's hard-negative test, its pairing) must not rescan the line,
		// which is what the line-scoped hard-negative test computed once per line protects.
		name:            "creditcard_security_codes",
		new:             func() validatorUnderTest { return creditcard.NewValidator() },
		unit:            "card 4532015112830366 cvv 123 ",
		minMatches:      600,
		wantMatchGrowth: true,
		threshold:       5 * time.Second,
	},
	// The 13 remaining text-mode validators (METADATA excluded — it scans
	// extracted file metadata, not text windows). Each unit is a dense,
	// match-bearing line; keyword-gated validators (dob, driverslicense,
	// medicalid, otp, passport, bankaccount US-account) carry their trigger
	// keyword so the per-match context scan — the O(n^2)-prone path — is
	// actually exercised, not short-circuited by an empty candidate set.
	{
		name:            "address",
		new:             func() validatorUnderTest { return address.NewValidator() },
		unit:            "ship to 123 Main St and 456 Oak Ave and 789 Elm Blvd, Springfield IL 62704 ",
		minMatches:      800,
		wantMatchGrowth: true,
		threshold:       5 * time.Second,
	},
	{
		name:            "bankaccount",
		new:             func() validatorUnderTest { return bankaccount.NewValidator() },
		unit:            "routing 026009593 account 1234567890 iban DE89370400440532013000 swift BOFAUS3N ",
		minMatches:      1000,
		wantMatchGrowth: true,
		threshold:       5 * time.Second,
	},
	{
		name:            "cloudresources",
		new:             func() validatorUnderTest { return cloudresources.NewValidator() },
		unit:            "arn:aws:iam::123456789012:role/Admin arn:aws:s3:::my-bucket/key i-0abcd1234ef567890 ",
		minMatches:      500,
		wantMatchGrowth: true,
		threshold:       5 * time.Second,
	},
	{
		name: "dob",
		new:  func() validatorUnderTest { return dob.NewValidator() },
		// The old unit repeated four dates, which extractDates dedups per line: the
		// match count was 4 at every size. This validator was in fact quadratic
		// (22s on a 64KB single line) while THIS SUBTEST reported normal growth —
		// the concrete miss that motivated hardening the whole file.
		gen:             genDOB,
		threshold:       5 * time.Second,
		minMatches:      300,
		wantMatchGrowth: true,
	},
	{
		name:            "driverslicense",
		new:             func() validatorUnderTest { return driverslicense.NewValidator() },
		unit:            "driver license D1234567 dl 12345678 licence D123-4567-8901 dmv A9876543 ",
		minMatches:      1000,
		wantMatchGrowth: true,
		threshold:       5 * time.Second,
	},
	{
		name: "intellectualproperty",
		new:  func() validatorUnderTest { return intellectualproperty.NewValidator() },
		gen:  genIntellectualProperty,
		// This validator CONSOLIDATES: thousands of candidates become one
		// aggregate finding, so a match-growth requirement would be wrong here.
		// The floor still holds the timing honest (1 real finding, not 0).
		threshold:  5 * time.Second,
		minMatches: 1,
	},
	{
		name:            "medicalid",
		new:             func() validatorUnderTest { return medicalid.NewValidator() },
		unit:            "npi 1234567893 dea FC9825487 mbi 1EG4-TE5-MK73 mrn 8432197 patient record ",
		minMatches:      1000,
		wantMatchGrowth: true,
		threshold:       5 * time.Second,
	},
	{
		name:            "otp",
		new:             func() validatorUnderTest { return otp.NewValidator() },
		unit:            "2fa secret K5CUWY3ZNRXW4Z3T totp KRUGKIDROVUWG2ZA backup code abcd-efgh-1234 ",
		minMatches:      800,
		wantMatchGrowth: true,
		threshold:       5 * time.Second,
	},
	{
		name:            "passport",
		new:             func() validatorUnderTest { return passport.NewValidator() },
		unit:            "passport 512345678 travel document L8837362 visa passport no 987654321 ",
		minMatches:      500,
		wantMatchGrowth: true,
		threshold:       5 * time.Second,
	},
	{
		name: "personname",
		new:  func() validatorUnderTest { return personname.NewValidator() },
		// The old unit repeated four names -> 4 matches at every size.
		gen:             genPersonName,
		minMatches:      300,
		wantMatchGrowth: true,
		// personname and secrets are the heaviest validators per byte
		// (dictionary lookups per candidate token; entropy + multi-pattern
		// secret scanning). They scale LINEARLY — the ratio check below is the
		// true O(n^2) guard and holds for them — but their linear constant is
		// large enough that the 128KB 4x input runs ~6s on the slow, shared
		// macos CI runner (well under 100ms locally). A 15s absolute ceiling
		// keeps a genuine quadratic blowup (which would be many tens of
		// seconds on this input) failing loudly while tolerating runner noise.
		threshold: 15 * time.Second,
	},
	{
		name:            "secrets",
		new:             func() validatorUnderTest { return secrets.NewValidator() },
		unit:            "AWS_KEY=AKIAIOSFODNN7EXAMPLE token=ghp_1234567890abcdefghij1234567890abcdef ",
		minMatches:      500,
		wantMatchGrowth: true,
		threshold:       15 * time.Second, // see personname note: heavy-but-linear
	},
	{
		// #769: the provider families without a vendor-fixed length are found by a
		// hand-rolled run scan (findProviderRuns) with a straddle cut and a resume-
		// at-the-cut rule, not by the regex engine. This input is what would make a
		// careless version of that scan quadratic: distinct over-long tokens of all
		// three families, some glued to the next with nothing between (the straddle
		// path), some separated. The secrets unit above never reaches that code.
		name:            "secrets_provider_runs",
		new:             func() validatorUnderTest { return secrets.NewValidator() },
		gen:             genProviderRuns,
		minMatches:      1500,
		wantMatchGrowth: true,
		threshold:       15 * time.Second,
	},
	{
		// #1303: the not-a-credential rules run once per candidate (secrets/not_a_literal.go). On one long
		// line of template actions each candidate asks whether it lies inside an action, and a rule that
		// looked for the action's opener by scanning the line again for each candidate would be quadratic
		// here. A made-up literal after each action is the finding the line keeps, so the match count is
		// real and grows with the input. 2,400 repetitions at the base, 9,600 at 4x (about 1 MiB).
		name:            "secrets_not_a_literal_template_actions",
		new:             func() validatorUnderTest { return secrets.NewValidator() },
		gen:             genTemplateActionsLine,
		baseReps:        2400,
		minMatches:      2000,
		wantMatchGrowth: true,
		threshold:       15 * time.Second,
	},
	{
		// #1303: the same line made of references (`%NAME%`, a quoted backtick command), which the
		// single-reference rule judges by reading the value alone. No `$` on this line, for the reason
		// genReferencesLine gives.
		//
		// 600 repetitions at the base, 2,400 at 4x (about 256 KiB), a quarter of the template row.
		// That row is large because the template rule keeps state for the line (lineShapes), and
		// only a long line shows a rescan per candidate. This rule and the name rules keep none:
		// each reads the candidate and a bounded walk beside it, and each bound has a row in
		// not_a_literal_test.go that fails when it is lifted. At about 1 MiB these two rows took
		// 40 s and 46 s of this guard's 167 s on ubuntu-24.04.
		name:            "secrets_not_a_literal_references",
		new:             func() validatorUnderTest { return secrets.NewValidator() },
		gen:             genReferencesLine,
		baseReps:        600,
		minMatches:      500,
		wantMatchGrowth: true,
		threshold:       15 * time.Second,
	},
	{
		// #1303: the same line made of names, which the name rules judge by the key before each value
		// (a bounded walk back) and by the value's own bytes. Sized as the references row, for the
		// same reason.
		name:            "secrets_not_a_literal_names",
		new:             func() validatorUnderTest { return secrets.NewValidator() },
		gen:             genNamesLine,
		baseReps:        600,
		minMatches:      500,
		wantMatchGrowth: true,
		threshold:       15 * time.Second,
	},
	{
		// #766: the URI user-info source parses every authority on a line. Dense: distinct
		// credentialed URIs on ONE line, each reporting its password, so what grows is the per-URI
		// work -- the scheme walk-back, the authority scan, the last-@ split, the grammar checks,
		// and the overlap check against the line's other findings.
		name:            "secrets_uri_userinfo_dense",
		new:             func() validatorUnderTest { return secrets.NewValidator() },
		gen:             genURIUserinfo,
		minMatches:      400,
		wantMatchGrowth: true,
		threshold:       15 * time.Second,
	},
	{
		// #766: ONE authority with no terminator, `x://` and then a long run of `a@h:`, so the last
		// `@` is four bytes from the end and the user info is everything before it. A parser that
		// re-scanned or re-validated from each `@` is quadratic here. The password is the whole run
		// and is reported: there is no length cap, since a cap is a way to hide a credential.
		// One finding at every size, so match growth is not required. 32 KB base, 128 KB 4x: about
		// 150 ms of base CPU here, far above what the clock needs to resolve the ratio.
		name:       "secrets_uri_userinfo_no_terminator",
		new:        func() validatorUnderTest { return secrets.NewValidator() },
		gen:        genURIUserinfoNoTerminator,
		minMatches: 1,
		baseReps:   8192,
		threshold:  15 * time.Second,
	},
	{
		// #1023 / #902 Part C: the four detections added after the rows above, each timed on its own
		// carrier with distinct values (complexity_part_c_test.go has the generators).
		//
		// MEASURED when the rows were added (linux/amd64, 16 CPUs, host load 14-20, CPU clock, 4 pairs,
		// 6 runs of the correct code; the same readings under -race for one row at a time, since the
		// whole guard skips under -race). Correct code reads 3.83x-4.11x on all four rows (margin below
		// the 8.0 bound: >= 1.95x). A "quadratic overlay" is a one-line mutant of the production file
		// that rescans from the start per item, run with `go test -overlay`; the readings are the best
		// regressed ratio and its margin above 8.0:
		//
		//	http_auth.go  re-run reBasicScheme over the line per Basic match     12.63x  1.58x
		//	password_hashes.go  re-run rePasswordHash over line[:start] per hash 14.07x  1.76x
		//	private_key_containers.go  scan content[:start] for a Private-MAC
		//	    regex per PuTTY header                                           10.03x  1.25x
		//	jwk_private.go  score each member with an empty line hint, so the
		//	    keyword search runs over the whole line per member               18.31x  2.29x
		//
		// The PuTTY mutant is below the 1.5x the repo asks for. The reason is the instrument, not the
		// row: the PuTTY base spends 71% of its CPU profile in the generic keyword path
		// (findKeywordSecrets, cumulative; 0.24 s per ValidateContent call at 400 keys), which the
		// Part C source sits beside, and ratio = 4*(1+3f) needs the quadratic term f to be a third of the base reading
		// before 8.0 is crossed (see TestGrowthRatioMissesASparseQuadratic). Cheaper mutants did NOT
		// fail: a literal-anchored rescan of the PuTTY prefix read 8.06x here (7.71x on an earlier,
		// larger fixture) and 6.27x or 4.33x with two other regexes, a JWK re-tokenizer 7.08x, and a
		// removed enclosure bound (containerCoverScanLimit) 4.03x on JWK (3.89x on an earlier PuTTY
		// fixture): those quadratics are real but sit under the detection floor.
		//
		// HTTP authentication headers (http_auth.go): a Basic and a Bearer credential per repetition on
		// ONE line, so the per-line regex passes and the decode pipeline run over every candidate.
		name:            "secrets_http_auth_headers",
		new:             func() validatorUnderTest { return secrets.NewValidator() },
		gen:             genHTTPAuthHeaders,
		minMatches:      700,
		wantMatchGrowth: true,
		threshold:       15 * time.Second,
	},
	{
		// PuTTY Private-Lines (private_key_containers.go findPuttyContainers): one whole ed25519 .ppk
		// per repetition with real line breaks, so the header scan, the Private-Lines window and the
		// line walk repeat per key. Real breaks rather than the `\n` escape: on one line the generic
		// keyword path costs 3x more per byte, which shrinks the share the container pass has.
		name:            "secrets_putty_private_lines",
		new:             func() validatorUnderTest { return secrets.NewValidator() },
		gen:             genPuttyPrivateLines,
		minMatches:      350,
		wantMatchGrowth: true,
		threshold:       15 * time.Second,
	},
	{
		// A long `$6$` line (password_hashes.go): distinct sha512crypt hashes on ONE line, the case
		// where a per-hash re-scan of the line from its start would be quadratic.
		name:            "secrets_sha512crypt_line",
		new:             func() validatorUnderTest { return secrets.NewValidator() },
		gen:             genSHA512CryptLine,
		minMatches:      350,
		wantMatchGrowth: true,
		threshold:       15 * time.Second,
	},
	{
		// A JWK with many members (jwk_private.go): six private members per key on one line, so the
		// per-line bookkeeping of appendJWKPrivateMembers (same-text map, enclosure check) is timed.
		// baseReps 100 (39 KB) and 400 (156 KB) on purpose: measured on this tree, between 400 and 500
		// repetitions (~160-195 KB on one line) the quoted-entropy path starts scoring each member 80
		// instead of 50, the JWK pass no longer replaces them (2400 -> 19 jwk_private_member findings),
		// and two sizes on opposite sides of that point would time two different paths. The floor is
		// 600 of the base's 700 findings, so it fails unless >= 500 are jwk_private_member.
		name:            "secrets_jwk_private_members",
		new:             func() validatorUnderTest { return secrets.NewValidator() },
		gen:             genJWKPrivateMembers,
		minMatches:      600,
		wantMatchGrowth: true,
		baseReps:        100,
		threshold:       15 * time.Second,
	},
	{
		name: "socialmedia",
		// This validator is CONFIG-GATED: NewValidator alone leaves
		// patternsConfigured false, so ValidateContent returns immediately at
		// validator.go's "patterns configured" check. The old subtest measured
		// that early return — a ~42ns no-op that could never fail. Configure it
		// from the shipped config.yaml so the real scan runs.
		new: newConfiguredSocialMedia,
		// URL-shaped profiles, one per line. Two constraints, both measured:
		//   - "@handle" text does NOT match: the shipped config's handle regex is
		//     PCRE and RE2 rejects it, so it is silently dropped (tracked
		//     separately). Only URL patterns actually fire.
		//   - Both sizes must sit on the SAME side of maxClusterMatches (1000),
		//     because above it clustering is skipped. Straddling the cap compared
		//     two different code paths and made the big input measure 4x FASTER
		//     than the base (226ms at 400 matches vs 213ms at 1600). These sizes
		//     stay above it, where the path is linear.
		gen: genSocialMediaProfile,
		// 1200 base / 4800 big: both above maxClusterMatches, per the note above.
		baseReps:        1200,
		threshold:       5 * time.Second,
		minMatches:      1100,
		wantMatchGrowth: true,
	},
	{
		name:            "vin",
		new:             func() validatorUnderTest { return vin.NewValidator() },
		unit:            "vin 1HGCM82633A004352 vehicle 2FMDK3GC4BBA12345 vin JH4KA7561PC008269 ",
		minMatches:      500,
		wantMatchGrowth: true,
		threshold:       5 * time.Second,
	},
	{
		name: "nationalid",
		new:  func() validatorUnderTest { return nationalid.NewValidator() },
		// One labelled valid value per type, plus an unlabelled one and a label with a failing value.
		// Each value is split across two literals so this source line is not itself a finding.
		unit: "CPF nº " + "234.567." + "890-92 RUT: " + "12.345." + "678-5 CUIL " + "20-12345678" + "-6 " +
			"Employee SIN: " + "123 456" + " 782 CURP: " + "FAKE900101HDF" + "XXX09 ref 234.567.890-93 SIN: 123 456 789 ",
		minMatches:      1000,
		wantMatchGrowth: true,
		threshold:       5 * time.Second,
	},
	{
		name: "dob-dotted-2y",
		new:  func() validatorUnderTest { return dob.NewValidator() },
		// The dotted two-digit-year path (x.y.zz, shaped like a semver string) tests
		// the whole line for version words once per candidate on main 200b4841: 18.9 s
		// for 4,000 values on one line, #1242. genDOB does not reach it.
		gen:             genDOBDotted,
		threshold:       5 * time.Second,
		minMatches:      300,
		wantMatchGrowth: true,
	},
}

// TestValidatorComplexityIsSubQuadratic checks that a 4x input step does not roughly sixteen-fold
// the work any validator does. maxGrowthRatio is the limit: linear is ~4x, quadratic ~16x.
//
// 8.0, unchanged in value but now resting on a different measurement, because the statistic
// underneath it changed. It is a ratio of MINIMUM CPU readings with GC disabled — the estimator in
// internal/perfguard — rather than a median of wall-clock ratios, and that is what makes one number
// viable on a loaded runner.
//
// Why the old basis had to be replaced (#579): under 28 external busy-loop processes on 14 CPUs
// with -race, the wall-clock statistic INVERTED — a genuine O(n^2) validator read 9.94x while a
// single-pass one read 10.20x. The populations did not merely overlap; the linear reading was the
// higher of the two, and at 10.20x it is above this threshold, which is #546 exactly: the guard
// failing on correct code. No threshold can fix that, because the ordering itself was wrong. Two
// causes, both measured and both removed:
//
//   - CONTENTION inflates the base term hardest, because a short measurement is descheduled
//     proportionally more than a long one, and that drives the ratio DOWN toward passing.
//     Contention steals wall time without changing cycle count, so CPU time is immune to it and
//     getrusage(RUSAGE_SELF) excludes other processes entirely.
//   - GC is real CPU work and scales with heap, so it survives the switch of clocks. An
//     ALLOCATING linear validator read 10.04x with GC on and 3.95x with it off. Production
//     validators allocate a Match per finding and cannot avoid it, which is why GC is disabled
//     for the measurement rather than the fixtures being rewritten.
//
// PER-PLATFORM POPULATIONS, from CI rather than from one machine (#599). The original derivation
// of 8.0 was measured on darwin/arm64 alone, and it claimed "1.74x above the worst correct reading
// and 1.75x below the observed quadratic" for a population of 3.81x-4.60x. That claim was not
// checkable anywhere else: `go test` hides t.Logf for a PASSING package unless -v is set, so these
// ratios had never appeared in any CI log. A continue-on-error step now prints all 18 targets plus
// every control on all three runners, every run. Quoted from run 34281522336 on main, all 18:
//
//	                    correct code        quadratic control   linear control
//	ubuntu-latest       3.30x - 4.64x       15.16x              3.93x
//	macos-latest        3.86x - 4.65x       15.49x              4.06x
//	windows-latest      0 of 18 asserted    not asserted        not asserted
//
// The extremes are the same validators on both platforms: passport lowest, personname highest. So
// 8.0 sits 1.72x above the worst correct reading and 1.90x-1.94x below the quadratic — the ≥1.5x
// margin the repo asks for holds on BOTH sides on both platforms that assert.
//
// IN THAT RUN. Over 22 runs at 2 pairs it did not hold on macos-latest: correct validators reached
// 7.06x (driverslicense) and 6.93x (cloudresources), a 1.13x margin, while ubuntu-latest's worst was
// 4.93x. The threshold was not the problem — the estimator's sample count on an unstable runner
// was — so the fix was perfguard.DefaultPairs, not this number; its comment has the table. Every
// asserted reading now logs its margin and the runner image (perfguard.ReportMargin), and a margin
// under 1.5x is raised as a GitHub Actions warning, so the next drift is reported rather than found. The measurement
// configuration is also no longer -race: this guard skips under the detector (see the Skip below),
// so the population above is the plain one, which is what CI actually runs.
//
// WINDOWS ASSERTS NOTHING, and that is the real coverage hole here. Its CPU clock advances in
// 15.625ms steps, and every one of the 18 targets has a base reading spanning 1-7 of them, under
// the 8 that perfguard requires — so the tick gate declines all 18 and both controls. That gate is
// correct, not over-strict: vin's raw reading there was "7.00x" from base=15.625ms big=109.375ms
// with per-pair samples [9.00x 3.50x], one integer over another, and the 9.00x sample would have
// FAILED correct code at this threshold. The gate converts a false failure into a silent skip,
// which is the right trade but leaves the platform uncovered. Closing it means resizing 18 fixtures
// to hold a ~125ms base on Windows; filed separately rather than decided here.
//
// The threshold's DETECTION FLOOR is a separate limit from its margin, and it is arithmetic:
// ratio = 4*(1+3f) for a 4x step, so ratio > 8.0 requires the quadratic term to be more than a
// third of the base reading. A genuine O(n^2) path taken on a sparse subset of matches falls below
// that and passes — pinned, with the measurements, by TestGrowthRatioMissesASparseQuadratic.
//
// Kept from the earlier derivation because they are still true and still the reason this is one
// number rather than a per-configuration table: -race compresses a wall-clock ratio about 1.24x
// (it inflates the base 1.39x and the big term 1.11x on a reproduced dob quadratic), and #509
// reported correct readings up to 8.29x under GOMAXPROCS=1 which never reproduced here. Both were
// arguments about wall clock. The ratio is logged on every run, with the clock named, so the
// evidence for the next change is in CI output rather than inferred from a failure.
//
// The one dependency this rests on is that nothing else in this process burns CPU during a
// measurement — see TestNothingInThisPackageRunsInParallel, which enforces it.
const maxGrowthRatio = 8.0

func TestValidatorComplexityIsSubQuadratic(t *testing.T) {
	// NOT under the race detector. It is run without it by its own CI step, so coverage is unchanged.
	//
	// This guard measures single-goroutine CPU-time ratios. The race detector cannot find anything here
	// -- nothing in it runs concurrently -- and it costs two things that matter:
	//
	//  1. MEMORY, catastrophically. Measured on this guard: 101 MB without -race against 6.9-8.1 GB
	//     with it, a ~70x amplification. That killed CI. On ubuntu-latest, sampled every 15s,
	//     goldencorpus.test grew 1.2GB -> 14.4GB in 45 seconds, exhausted 16GB of RAM and all 3GB of
	//     swap, and the runner was SIGTERM'd mid-suite with no test reporting FAIL -- six times, and it
	//     cost six wrong hypotheses to find. The chain: the socialmedia validator allocates ~30KB per
	//     match, -race multiplies that ~22x to ~663KB, its big reading produces 4,800 matches (3.0GB),
	//     and the guard holds 2*pairs readings with GC disabled. Its fixture cannot shrink -- both sizes
	//     must stay above maxClusterMatches (1000) or they measure different code paths.
	//
	//  2. ACCURACY. -race compresses the very ratios this guard compares, which is why the file carries
	//     raceCeilingMultiplier and why #509 had to retune a threshold. Removing it removes the reason
	//     for those adjustments rather than compensating for them again.
	//
	// The socialmedia validator's ~30KB per match is a real inefficiency in its own right, filed
	// separately -- a user scanning a file of profile URLs pays it too, without -race to blame.
	if raceDetectorEnabled {
		t.Skip("complexity guard runs without -race: it measures single-goroutine CPU ratios, and -race " +
			"costs ~70x memory (101MB -> 6.9-8.1GB, which OOM-killed ubuntu-latest) while compressing " +
			"the ratios being compared. A dedicated CI step runs it without the detector.")
	}

	if testing.Short() {
		t.Skip("complexity guard skipped in -short mode")
	}

	for _, tgt := range complexityTargets {
		tgt := tgt
		t.Run(tgt.name, func(t *testing.T) {
			// Two single-line inputs: base and 4x. A single long line is the
			// worst case for the per-line rescan pattern.
			baseReps := 400
			if tgt.baseReps > 0 {
				baseReps = tgt.baseReps
			}
			baseLine := buildComplexityInput(tgt.unit, tgt.gen, baseReps)
			bigLine := buildComplexityInput(tgt.unit, tgt.gen, baseReps*4) // 4x size

			// Absolute ceiling: even the big input must finish quickly. With
			// bounded execution and linear scanning this is generous; an O(n^2)
			// blowup on a dense line would blow past it.
			// ONE measurement drives all three assertions below — ceiling, non-vacuity and
			// growth. Timing each validator separately for the ceiling doubled the cost of the
			// slowest test in the repo for no extra information.
			g := growthRatio(t, tgt.new, baseLine, bigLine)
			tBase, nBase := g.BaseWallMin, g.baseMatches
			tBig, nBig := g.BigWallMin, g.bigMatches

			// NON-VACUITY FLOOR. Both assertions below are ceilings or ratios, and
			// both pass trivially when the validator matches nothing: a reject path
			// is fast and its ratio is noise. Three subtests in this file were
			// silently in that state (ipaddress and socialmedia matched nothing;
			// dob matched a flat 4) while dob was quadratic in production. Assert
			// the measurement had something to measure BEFORE trusting the timing.
			if tgt.minMatches > 0 {
				if nBase < tgt.minMatches {
					t.Fatalf("%s: base input produced %d matches, want >= %d — the timing "+
						"assertions below would be measuring a reject path, not the scan",
						tgt.name, nBase, tgt.minMatches)
				}
				if nBig < tgt.minMatches {
					t.Fatalf("%s: 4x input produced %d matches, want >= %d — a validator that "+
						"stops matching as input grows makes a timing ceiling meaningless",
						tgt.name, nBig, tgt.minMatches)
				}
			}
			if tgt.wantMatchGrowth && nBig <= nBase {
				t.Errorf("%s: 4x input produced %d matches vs %d at base — the match count "+
					"must grow with the input, otherwise per-match cost is constant and a "+
					"per-match O(n^2) path passes the ratio check below",
					tgt.name, nBig, nBase)
			}

			// The absolute ceiling is scaled when the race detector is active.
			//
			// CI runs this suite with -race, which instruments every memory access
			// and costs 10-20x on scan-heavy code. Measured on the socialmedia
			// target: 0.33s without -race, 4.97s with it, against a 5s ceiling —
			// passing by 30ms on a developer machine and failing at 7-13s on the
			// slower CI runners. That is a property of the instrumentation, not an
			// O(n^2) regression.
			//
			// The RATIO check below is the assertion that actually detects quadratic
			// behaviour. It is NOT unaffected by -race, which is what this comment
			// claimed until #509 measured it: -race inflates the base term more than the
			// big one (1.39x against 1.11x on a reproduced dob quadratic), so the growth
			// factor COMPRESSES by about 1.24x. maxGrowthRatio accounts for that. Keeping
			// a tight ceiling for normal runs preserves its value as a backstop against a
			// pathological absolute blow-up.
			ceiling := tgt.threshold
			if raceDetectorEnabled {
				ceiling *= raceCeilingMultiplier
			}
			if tBig > ceiling {
				t.Errorf("%s: 4x input took %v (> %v ceiling%s) — possible O(n^2) regression on a single long line",
					tgt.name, tBig, ceiling, raceNote())
			}

			// Relative growth: 4x input under linear scaling is ~4x time; under
			// quadratic it is ~16x. Fail above 12x (generous headroom for
			// constant factors, GC, and measurement noise on small absolute
			// times). Only meaningful when the base time is large enough to
			// measure; below 2ms the ratio is dominated by noise.
			{
				ratio, gBase, gBig, clock, samples := g.Ratio, g.BaseMin, g.BigMin, g.Clock, g.Samples
				// Logged on every run, not only on failure. This guard governs 18 targets from
				// one threshold, and the margin between the correct and regressed populations is
				// the thinnest in the repo (#509) — so the readings need to be visible in CI
				// output rather than reconstructable only from a failure.
				t.Logf("%s: 4x input took %.2fx longer on the %s clock (min base=%v big=%v over %d pairs %s; ceiling pair wall base=%v big=%v)%s",
					tgt.name, ratio, clock, gBase, gBig, perfguard.DefaultPairs, perfguard.FormatRatios(samples), tBase, tBig, raceNote())

				// See internal/perfguard for why this is a ratio of minimum CPU readings
				// rather than one wall-clock pair.
				//
				// Asserted only when the base reading spans enough CLOCK TICKS for the ratio to be a
				// measurement rather than arithmetic on tick counts. Measured on windows-latest, where
				// the CPU clock advances 15.625ms at a time, this assertion was comparing integers:
				// `ssn` reported "5.00x" from base=46.875ms big=234.375ms, which is 3 ticks over 15,
				// and a linear control reported exactly "2.00x" from 2 ticks over 1. Every Windows
				// reading in that run was an exact multiple of the tick.
				//
				// A skip here is not a silent hole: the tick count is logged above on every run, the
				// absolute ceiling and the match-count floors still assert on every platform, and the
				// ratio is still asserted wherever the clock can support it -- which is Linux and
				// macOS, so a regression is still caught by CI. Asserting on 1-tick readings was the
				// hole, because it can fail on correct code and pass a real regression.
				if _, resolvable := g.Ticks(); !resolvable {
					t.Logf("%s: growth ratio NOT asserted — %s", tgt.name, g.ResolutionNote())
				} else {
					perfguard.ReportMargin(t, tgt.name, g.Growth, maxGrowthRatio, perfguard.StayBelow)
					if ratio > maxGrowthRatio {
						t.Errorf("%s: 4x input took %.1fx longer on the %s clock (minimum of %d pairs, "+
							"base=%v big=%v, per-pair %v) — superlinear growth suggests an O(n^2) regression. %s",
							tgt.name, ratio, clock, perfguard.DefaultPairs, gBase, gBig,
							perfguard.FormatRatios(samples), g.ResolutionNote())
					}
				}
			}
		})
	}
}

// buildComplexityInput scales a target's input to reps repetitions, from either a
// static unit or a per-index generator. Exactly one of the two is set; the
// non-vacuity test enforces that.
func buildComplexityInput(unit string, gen func(int) string, reps int) string {
	if gen == nil {
		return strings.Repeat(unit, reps)
	}
	var sb strings.Builder
	for i := 0; i < reps; i++ {
		sb.WriteString(gen(i))
	}
	return sb.String()
}

// growth is one growthRatio measurement: the shared estimator's reading plus the match counts.
//
// The counts are not decoration. They are what proves the durations measured real scanning work
// rather than an early return — discarding them is how three subtests in this file once became
// no-ops without anything failing. They live here rather than in internal/perfguard because they are
// specific to validators, while the timing is not.
type growth struct {
	perfguard.Growth

	baseMatches, bigMatches int
}

// growthRatio measures both inputs and returns the ratio of their minimum CPU readings.
//
// The estimator itself is internal/perfguard — CPU time rather than wall clock, GC disabled across
// the readings, and a ratio of minimums on both sides. That package's doc comment carries the
// measurements behind each of those three choices, including the run where a wall-clock median
// ranked a genuine O(n^2) validator BELOW a linear one. It is shared rather than private here
// because the SVG extraction guards need the same statistic, and two copies of a measurement
// technique drift.
func growthRatio(t *testing.T, newV func() validatorUnderTest, baseLine, bigLine string) growth {
	t.Helper()

	// Captured from inside the timed closures. ValidateContent is deterministic for a given input,
	// so every pair records the same count and the last write is the same as the first.
	var baseMatches, bigMatches int

	g, err := perfguard.Measure(perfguard.DefaultPairs,
		func() { baseMatches = validateOnce(t, newV(), baseLine) },
		func() { bigMatches = validateOnce(t, newV(), bigLine) })
	if err != nil {
		t.Fatalf("measuring growth: %v", err)
	}
	return growth{Growth: g, baseMatches: baseMatches, bigMatches: bigMatches}
}

// validateOnce runs ValidateContent once and returns how many matches it produced.
func validateOnce(t *testing.T, v validatorUnderTest, content string) int {
	t.Helper()

	matches, err := v.ValidateContent(content, "<complexity>")
	if err != nil {
		t.Fatalf("ValidateContent error: %v", err)
	}
	return len(matches)
}
