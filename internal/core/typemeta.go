// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package core

import "sort"

// TypeDescriptor is the per-Match.Type (sub-type) metadata that the output
// formatters look up. It is the single source of truth for type-keyed display
// strings that were previously scattered across the SARIF and gitlab-sast
// formatter packages (v2 gap 3.3). It is keyed by Match.Type — the SUB-TYPE a
// validator emits (e.g. "VISA", "AWS_ACCESS_KEY", "AUTHOR_INFO"), NOT the
// validator name.
//
// IMPORTANT — per-field presence, not per-key presence: the legacy formatter
// maps had DIFFERENT key sets. A SARIF description exists for EMAIL but not for
// VISA; a gitlab description exists for VISA but not for AWS_ARN. So a field
// left at its zero value means "this consumer had no entry for this type and
// must fall back to its own generic default." Each accessor below replicates
// its origin map's exact key set and fallback, so migrating to this registry is
// byte-identical. Do NOT collapse the empty fields into shared values.
type TypeDescriptor struct {
	// SARIF rule description (origin: sarif/constants.go RuleDescriptions).
	// Empty SARIFShort means the type had no SARIF entry → SARIF generic fallback.
	SARIFShort string
	SARIFFull  string
	SARIFHelp  string

	// SARIF sensitivity weight 0–10 (origin: sarif/mapper.go sensitivityWeights).
	// Zero means "no entry" → SARIF default of 5.0 (the legacy `==0 → 5.0` quirk).
	SARIFSensitivityWeight float64

	// gitlab-sast LIVE strings (origin: gitlab-sast/sanitizer.go). The mapper's
	// own message/description maps are dead (overwritten in formatter.go), so
	// only the sanitizer's two maps are migrated here.
	// Empty GitLabCheckDesc → gitlab "Sensitive data (<type>)" fallback.
	GitLabCheckDesc string
	// Empty GitLabRemediation → gitlab generic "Review the detected…" fallback.
	GitLabRemediation string

	// GitLabName is the gitlab-sast vulnerability display name (origin:
	// gitlab-sast/mapper.go generateVulnerabilityName/nameMap). It is keyed by
	// VALIDATOR NAME (e.g. CREDIT_CARD), not sub-type, so sub-types like VISA
	// have no entry and fall back to the mapper's strings.Title("…")+" Detected"
	// rule. Empty GitLabName → that fallback. Note this is NOT always equal to
	// SARIFShort (e.g. SECRETS differs: "Secret/API Key Detected" vs "Secret or
	// API Key Detected"), so it is a distinct field.
	GitLabName string
}

// sarifCloudDesc is the shared SARIF rule description for every cloud-provider
// resource identifier sub-type (origin: sarif/constants.go cloudResourceDescription).
var sarifCloudDesc = TypeDescriptor{
	SARIFShort: "Cloud Resource Identifier Detected",
	SARIFFull:  "A cloud provider resource identifier (e.g. AWS ARN, Azure resource ID, GCP resource name, OCI OCID, IBM CRN, or Alibaba ARN) was detected in the scanned content. These identifiers can expose account, subscription, project, or tenant identity and infrastructure layout.",
	SARIFHelp:  "Cloud resource identifiers embed account/subscription/project anchors that reveal ownership and infrastructure topology. Avoid hardcoding them in source, logs, or shared documents. Use variables, parameters, or service discovery instead, and scrub identifiers from artifacts shared outside your organization.",
}

// ccRemediation is the shared gitlab remediation string for credit-card types.
const ccRemediation = "Remove or mask credit card numbers. Consider using tokenization for legitimate payment processing needs."

// typeDescriptors is the union of every type-keyed metadata entry from the
// legacy formatter maps, copied verbatim. A field is populated ONLY when the
// corresponding legacy map had that key; see TypeDescriptor for why.
//
// The typemeta_mirror_test.go test asserts this is a faithful, byte-for-byte
// mirror of the legacy maps before any formatter is migrated to read from it.
var typeDescriptors = func() map[string]TypeDescriptor {
	m := map[string]TypeDescriptor{}

	// --- SARIF + sensitivity, validator-name-level keys ---
	m["EMAIL"] = TypeDescriptor{
		SARIFShort:             "Email Address Detected",
		SARIFFull:              "An email address was detected in the scanned content. Email addresses can be considered personally identifiable information (PII) and may need to be protected depending on your compliance requirements.",
		SARIFHelp:              "Email addresses can be considered PII in many regulatory frameworks (GDPR, CCPA, etc.). Consider whether this email address should be present in the code or if it should be stored in a secure configuration system. If this is a test email or example, consider using example.com domain or clearly marking it as test data.",
		SARIFSensitivityWeight: 5.0,
		GitLabCheckDesc:        "Email address",
		GitLabRemediation:      "Remove email addresses or replace with example addresses (e.g., user@domain.example).",
	}
	m["SSN"] = TypeDescriptor{
		SARIFShort:             "Social Security Number Detected",
		SARIFFull:              "A Social Security Number (SSN) pattern was detected in the scanned content. SSNs are highly sensitive personally identifiable information (PII) that must be protected under various regulations.",
		SARIFHelp:              "Social Security Numbers are protected under numerous regulations including GDPR, HIPAA, and various state privacy laws. SSNs should never be stored in source code, configuration files, or logs. Remove this SSN immediately and ensure it is stored in a secure, encrypted system with appropriate access controls. Consider implementing tokenization or other data protection mechanisms.",
		SARIFSensitivityWeight: 10.0,
		GitLabCheckDesc:        "Social Security Number",
		GitLabRemediation:      "Remove Social Security Numbers from code and documentation. Use test data or anonymized identifiers instead.",
	}
	m["CREDIT_CARD"] = TypeDescriptor{
		SARIFShort:             "Credit Card Number Detected",
		SARIFFull:              "A credit card number pattern was detected in the scanned content. Credit card numbers are sensitive financial information that must be protected under PCI DSS and other regulations.",
		SARIFHelp:              "Credit card numbers must be protected according to PCI DSS requirements. They should never be stored in source code, logs, or unencrypted databases. Remove this credit card number immediately and ensure any payment processing uses PCI-compliant systems. Consider using tokenization services provided by payment processors. A number a payment processor or card network publishes as a test card (Adyen, Authorize.Net, Braintree, Checkout.com, Square and Stripe test-card pages) is still reported and redacted, but is capped at 15 (LOW) however the line around it reads; a real card one digit away from a published number keeps its score.",
		SARIFSensitivityWeight: 10.0,
		GitLabCheckDesc:        "Credit card number",
		GitLabRemediation:      ccRemediation,
	}
	m["PHONE"] = TypeDescriptor{
		SARIFShort:             "Phone Number Detected",
		SARIFFull:              "A phone number was detected in the scanned content. Phone numbers can be considered personally identifiable information (PII) depending on context and jurisdiction.",
		SARIFHelp:              "Phone numbers may be considered PII under various privacy regulations. Evaluate whether this phone number should be present in the code. If it's for testing purposes, use clearly fake numbers (e.g., 555-0100 to 555-0199 in North America). For production use, store phone numbers in secure configuration systems with appropriate access controls.",
		SARIFSensitivityWeight: 5.0,
		GitLabCheckDesc:        "Phone number",
		GitLabRemediation:      "Remove phone numbers or replace with example numbers (e.g., 555-0123).",
	}
	m["IP_ADDRESS"] = TypeDescriptor{
		SARIFShort:             "IP Address Detected",
		SARIFFull:              "An IP address was detected in the scanned content. IP addresses can be considered personally identifiable information under GDPR and other privacy regulations.",
		SARIFHelp:              "IP addresses are considered personal data under GDPR and similar regulations. Evaluate whether this IP address should be hardcoded. Consider using configuration files, environment variables, or service discovery mechanisms instead. If this is for testing, clearly document it as test data.",
		SARIFSensitivityWeight: 4.0,
		GitLabCheckDesc:        "IP address",
		GitLabRemediation:      "Remove IP addresses or replace with example addresses (e.g., 192.0.2.1).",
	}
	m["PASSPORT"] = TypeDescriptor{
		SARIFShort:             "Passport Number Detected",
		SARIFFull:              "A passport number pattern was detected in the scanned content. Passport numbers are highly sensitive personally identifiable information that must be protected.",
		SARIFHelp:              "Passport numbers are protected under various privacy and identity theft prevention regulations. They should never be stored in source code or logs. Remove this passport number immediately and ensure it is stored in a secure, encrypted system with strict access controls and audit logging.",
		SARIFSensitivityWeight: 10.0,
	}
	m["PERSON_NAME"] = TypeDescriptor{
		SARIFShort:             "Person Name Detected",
		SARIFFull:              "A person's name was detected in the scanned content. Names are considered personally identifiable information (PII) under various privacy regulations.",
		SARIFHelp:              "Person names are considered PII under GDPR, CCPA, and other privacy regulations. Evaluate whether this name should be present in the code. If it's test data, use clearly fictional names or anonymized identifiers. For production use, ensure names are stored securely with appropriate access controls and data retention policies.",
		SARIFSensitivityWeight: 6.0,
	}
	m["SECRETS"] = TypeDescriptor{
		SARIFShort:             "Secret or API Key Detected",
		SARIFFull:              "A potential secret, API key, password, or authentication token was detected in the scanned content. Exposed secrets can lead to unauthorized access and security breaches.",
		SARIFHelp:              "Secrets, API keys, and passwords should never be stored in source code or version control. Remove this secret immediately and rotate it if it has been committed. Use secret management systems like AWS Secrets Manager, HashiCorp Vault, or environment variables for storing sensitive credentials. Implement pre-commit hooks to prevent future secret commits.",
		SARIFSensitivityWeight: 9.0,
	}
	m["INTELLECTUAL_PROPERTY"] = TypeDescriptor{
		SARIFShort:             "Potential Intellectual Property Detected",
		SARIFFull:              "Content that may contain intellectual property markers (copyright notices, trademarks, patents) was detected. This could indicate third-party IP that requires proper attribution or licensing.",
		SARIFHelp:              "Ensure that any third-party intellectual property is properly licensed and attributed. Review your organization's policies on using external code and content. If this is your organization's IP, ensure proper copyright notices are in place. For third-party content, verify compliance with license terms.",
		SARIFSensitivityWeight: 7.0,
		GitLabCheckDesc:        "Intellectual property",
		GitLabRemediation:      "Review and remove proprietary information. Ensure compliance with intellectual property policies.",
	}
	m["METADATA"] = TypeDescriptor{
		SARIFShort:             "Sensitive Metadata Detected",
		SARIFFull:              "Sensitive metadata was detected in file properties. This may include author names, organization information, document history, or other potentially sensitive information embedded in file metadata.",
		SARIFHelp:              "File metadata can contain sensitive information that persists even when the visible content is sanitized. Review the detected metadata and determine if it should be removed. Consider using metadata scrubbing tools before sharing documents externally. Implement policies for metadata handling in your document management processes.",
		SARIFSensitivityWeight: 3.0,
		GitLabCheckDesc:        "Sensitive metadata",
		GitLabRemediation:      "Review and remove sensitive metadata from files before committing to version control.",
	}
	m["SOCIAL_MEDIA"] = TypeDescriptor{
		SARIFShort:             "Social Media Handle Detected",
		SARIFFull:              "A social media handle or username was detected in the scanned content. Social media identifiers can be used to link to personal profiles and may be considered PII in some contexts.",
		SARIFHelp:              "Social media handles can be used to identify individuals and may be considered personal information. Evaluate whether these handles should be present in the code. If they're for testing, use clearly fake handles. For production use, consider whether this information should be stored in a configuration system with appropriate access controls.",
		SARIFSensitivityWeight: 3.0,
	}
	m["VIN"] = TypeDescriptor{
		SARIFShort:             "Vehicle Identification Number Detected",
		SARIFFull:              "A Vehicle Identification Number (VIN) was detected in the scanned content. VINs can be used to identify vehicle owners and access personal information such as registration, insurance, and accident history.",
		SARIFHelp:              "VINs are linked to vehicle owner identity and can reveal personal information through public databases. They should not be stored in source code or logs. Remove VINs and use anonymized identifiers for testing. For production systems, store VINs in encrypted databases with appropriate access controls.",
		SARIFSensitivityWeight: 6.0,
		GitLabCheckDesc:        "Vehicle Identification Number",
		GitLabRemediation:      "Remove Vehicle Identification Numbers from code and documentation. VINs can be used to identify vehicle owners and their personal information.",
	}

	// --- Cloud sub-types: shared SARIF description, distinct 7.0 weights ---
	for _, k := range []string{"AWS_ARN", "AZURE_RESOURCE_ID", "GCP_RESOURCE_NAME", "OCI_OCID", "IBM_CRN", "ALIBABA_ARN", "CLOUD_RESOURCE_ID"} {
		d := sarifCloudDesc
		d.SARIFSensitivityWeight = 7.0
		m[k] = d
	}

	// --- gitlab-only sub-types (no SARIF description/weight; SARIF falls back) ---
	// Credit-card brand sub-types: gitlab description + remediation only.
	ccBrands := map[string]string{
		"VISA":             "Visa credit card",
		"MASTERCARD":       "Mastercard credit card",
		"AMERICAN_EXPRESS": "American Express credit card",
		"DISCOVER":         "Discover credit card",
		"JCB":              "JCB credit card",
		"DINERS_CLUB":      "Diners Club credit card",
	}
	for k, desc := range ccBrands {
		m[k] = TypeDescriptor{GitLabCheckDesc: desc, GitLabRemediation: ccRemediation}
	}
	// Secret/other gitlab sub-types. Note: GetCheckTypeDescription and
	// getRemediationGuidance have DIFFERENT key coverage — preserve that exactly
	// (e.g. SLACK_TOKEN/COMPANY_INFO have a description but NO remediation, so
	// they keep hitting gitlab's generic remediation fallback).
	m["API_KEY"] = TypeDescriptor{GitLabCheckDesc: "API key", GitLabRemediation: "Remove API keys and store them securely using environment variables or secret management systems."}
	m["AWS_ACCESS_KEY"] = TypeDescriptor{GitLabCheckDesc: "AWS access key", GitLabRemediation: "Remove AWS credentials immediately and rotate them. Use IAM roles or environment variables instead."}
	m["GITHUB_TOKEN"] = TypeDescriptor{GitLabCheckDesc: "GitHub token", GitLabRemediation: "Remove GitHub tokens and regenerate them. Use GitHub Actions secrets or environment variables instead."}
	m["SLACK_TOKEN"] = TypeDescriptor{GitLabCheckDesc: "Slack token"}
	m["GPS"] = TypeDescriptor{GitLabCheckDesc: "GPS coordinates", GitLabRemediation: "Remove GPS coordinates or replace with approximate/example coordinates if location data is needed for testing."}
	m["SOCIAL_MEDIA_CLUSTER"] = TypeDescriptor{GitLabCheckDesc: "Social media information"}
	m["PII_PERSON"] = TypeDescriptor{GitLabCheckDesc: "Personal information", GitLabRemediation: "Remove personal information or replace with anonymized test data."}
	m["PII_LOCATION"] = TypeDescriptor{GitLabCheckDesc: "Location information"}
	m["PII_ORGANIZATION"] = TypeDescriptor{GitLabCheckDesc: "Organization information"}
	m["DOCUMENT_COMMENTS"] = TypeDescriptor{GitLabCheckDesc: "Document comments"}
	m["AUTHOR_INFO"] = TypeDescriptor{GitLabCheckDesc: "Author information"}
	m["COMPANY_INFO"] = TypeDescriptor{GitLabCheckDesc: "Company information"}

	// --- gitlab-sast vulnerability display names (name tier, gap 3.3) ---
	// Verbatim from gitlab-sast/mapper.go generateVulnerabilityName's nameMap,
	// keyed by validator name. Applied as an overlay so a key can carry both a
	// GitLabCheckDesc (above) and a GitLabName without re-listing. Keys absent
	// here (incl. all sub-types) keep the mapper's strings.Title fallback.
	gitlabNames := map[string]string{
		"CREDIT_CARD":           "Credit Card Number Detected",
		"SSN":                   "Social Security Number Detected",
		"PASSPORT":              "Passport Number Detected",
		"EMAIL":                 "Email Address Detected",
		"PHONE":                 "Phone Number Detected",
		"IP_ADDRESS":            "IP Address Detected",
		"SECRETS":               "Secret/API Key Detected",
		"INTELLECTUAL_PROPERTY": "Intellectual Property Detected",
		"SOCIAL_MEDIA":          "Social Media Handle Detected",
		"VIN":                   "Vehicle Identification Number Detected",
		"METADATA":              "Sensitive Metadata Detected",
	}
	for k, name := range gitlabNames {
		d := m[k] // zero value if k had no SARIF/sensitivity entry
		d.GitLabName = name
		m[k] = d
	}

	return m
}()

// TypeMeta returns the descriptor for a Match.Type and whether the type has any
// registry entry. Callers should gate on the SPECIFIC field they consume (e.g.
// SARIFShort != "") and keep their own fallback when it is empty — see
// TypeDescriptor.
// kept: lookup the typemeta tests drive; production reads the registry through DescribeType.
func TypeMeta(t string) (TypeDescriptor, bool) {
	d, ok := typeDescriptors[t]
	return d, ok
}

// knownDetectionTypes is every detection type this tool can put in a report.
//
// It exists because a SARIF rule carries a helpUri, and a helpUri has to point at
// something. Measured by scanning this repository with every check enabled: 59 rules
// were emitted and ALL 59 helpUris were 404 -- they pointed into docs/checks/, a
// directory that has never existed. Every finding in every SARIF report a consumer
// has opened carried a dead documentation link.
//
// Deliberately SEPARATE from typeDescriptors. That map means "this type has bespoke
// per-formatter copy", and only 24 of these 59 do; the rest fall back to the generic
// SARIF description, which is existing correct behaviour this list does not change.
// Conflating the two would mean either inventing prose for 35 types or leaving them
// undocumented. Membership here means only "the tool can emit it, so
// docs/checks.md must carry an anchor for it".
//
// Derived by enumerating the rules the tool ACTUALLY emitted, not by reading
// validator source: sub-types are what reach a report (a credit card emits VISA; a
// bank account emits ABA_ROUTING / IBAN / SWIFT_BIC / US_BANK_ACCOUNT), and those
// are the strings the helpUri is built from. TestEveryEmittedTypeIsKnown keeps the
// list honest against real scan output.
var knownDetectionTypes = []string{
	"APPLICATION_INFO",  // METADATA sub-type; absent from the first draft of this list
	"AUTHOR_INFO",       // METADATA sub-type; absent from the first draft of this list
	"COMPANY_INFO",      // METADATA sub-type; absent from the first draft of this list
	"LAST_MODIFIED_BY",  // METADATA sub-type; absent from the first draft of this list
	"TEMPLATE_INFO",     // METADATA sub-type; absent from the first draft of this list
	"ABA_ROUTING",       // generic SARIF copy today
	"ALIBABA_ARN",       // generic SARIF copy today
	"AMERICAN_EXPRESS",  // generic SARIF copy today
	"API_KEY_OR_SECRET", // generic SARIF copy today
	"APPLE_CORPORATE",   // generic SARIF copy today
	"AWS_ACCESS_KEY",
	"AWS_ARN",               // generic SARIF copy today
	"AWS_SECRET_ACCESS_KEY", // generic SARIF copy today
	"AZURE_RESOURCE_ID",     // generic SARIF copy today
	"BUSINESS",              // generic SARIF copy today
	"CHI_NUMBER",            // MEDICAL_ID sub-type (#859)
	"CREDIT_CARD",
	"DATE_OF_BIRTH", // generic SARIF copy today
	"DEA_NUMBER",    // generic SARIF copy today
	"DINERS_CLUB",   // generic SARIF copy today
	"DISCOVER",      // generic SARIF copy today
	"DISPOSABLE",    // generic SARIF copy today
	"DOCKER_TOKEN",  // generic SARIF copy today
	"DOCUMENT_COMMENTS",
	"DRIVERS_LICENSE", // generic SARIF copy today
	"EDUCATIONAL",     // generic SARIF copy today
	"EMAIL",
	"GCP_RESOURCE_NAME", // generic SARIF copy today
	"GITHUB",            // generic SARIF copy today
	"GITHUB_TOKEN",
	"GITLAB_TOKEN",         // generic SARIF copy today
	"GMAIL",                // generic SARIF copy today
	"GOOGLE_CLOUD_API_KEY", // generic SARIF copy today
	"GOVERNMENT",           // generic SARIF copy today
	"IBAN",                 // generic SARIF copy today
	"IBM_CRN",              // generic SARIF copy today
	"IMAGE_METADATA",       // generic SARIF copy today
	"INSURANCE_MEMBER_ID",  // generic SARIF copy today
	"INTELLECTUAL_PROPERTY",
	"IP_ADDRESS",
	"JCB",          // generic SARIF copy today
	"JWT_TOKEN",    // generic SARIF copy today
	"MASTERCARD",   // generic SARIF copy today
	"MEDICARE_MBI", // generic SARIF copy today
	"MRN",          // generic SARIF copy today
	"NHS_NUMBER",   // MEDICAL_ID sub-type (#859)
	"NPI",          // generic SARIF copy today
	"OCI_OCID",     // generic SARIF copy today
	"OTPAUTH_URI",  // generic SARIF copy today
	"OTP_SECRET",   // generic SARIF copy today
	"PASSPORT",
	"PERSON_NAME",
	"PHONE",
	"PO_BOX",         // generic SARIF copy today
	"RECOVERY_CODES", // generic SARIF copy today
	"SLACK_TOKEN",
	"SSH_PRIVATE_KEY", // generic SARIF copy today
	"SSN",
	"STRIPE_API_KEY",      // generic SARIF copy today
	"SWIFT_BIC",           // generic SARIF copy today
	"US_BANK_ACCOUNT",     // generic SARIF copy today
	"US_MILITARY_ADDRESS", // generic SARIF copy today
	"US_RURAL_ROUTE",      // generic SARIF copy today
	"US_STREET_ADDRESS",   // generic SARIF copy today
	"VIN",
	"VISA", // generic SARIF copy today
	// The 38 below were found by TestEverySourceEmittableTypeIsKnown, which harvests the
	// SOURCE rather than the golden corpus: the corpus emits 32 types and cannot see a
	// reachable type it never triggers. Reachability spot-checked through the binary
	// (OUTLOOK, PROTONMAIL, CERTIFICATE emitted as SARIF ruleIds) and on real document
	// scans (CUSTOM_PROPERTY, DOCUMENT_DESCRIPTION, MANAGER_INFO, METADATA). See #704.
	"AOL",                   // EMAIL provider sub-type
	"ATLASSIAN",             // EMAIL provider sub-type
	"FASTMAIL",              // EMAIL provider sub-type
	"GITLAB",                // EMAIL provider sub-type
	"GOOGLE_WORKSPACE",      // EMAIL provider sub-type
	"ICLOUD",                // EMAIL provider sub-type
	"MAIL_RU",               // EMAIL provider sub-type
	"MICROSOFT_365",         // EMAIL provider sub-type
	"OUTLOOK",               // EMAIL provider sub-type
	"PROTONMAIL",            // EMAIL provider sub-type
	"SALESFORCE",            // EMAIL provider sub-type
	"SLACK",                 // EMAIL provider sub-type
	"TUTANOTA",              // EMAIL provider sub-type
	"YAHOO",                 // EMAIL provider sub-type
	"YANDEX",                // EMAIL provider sub-type
	"ZOHO",                  // EMAIL provider sub-type
	"MAESTRO",               // CREDIT_CARD brand sub-type
	"UNIONPAY",              // CREDIT_CARD brand sub-type
	"CERTIFICATE",           // SECRETS sub-type
	"PGP_PRIVATE_KEY",       // SECRETS sub-type
	"AUDIO_ARTIST_IDENTITY", // METADATA sub-type
	"AUDIO_CONTACT_INFO",    // METADATA sub-type
	"AUDIO_LOCATION_INFO",   // METADATA sub-type
	"AUDIO_METADATA",        // METADATA sub-type
	"CUSTOM_PROPERTY",       // METADATA sub-type
	"DEVICE_INFO",           // METADATA sub-type
	"DOCUMENT_DESCRIPTION",  // METADATA sub-type
	"DOCUMENT_KEYWORDS",     // METADATA sub-type
	"DOCUMENT_METADATA",     // METADATA sub-type
	"GPS",                   // METADATA sub-type
	"MANAGER_INFO",          // METADATA sub-type
	"SOFTWARE_USER_PATH",    // METADATA sub-type
	"VIDEO_CREATOR_INFO",    // METADATA sub-type
	"VIDEO_DEVICE_INFO",     // METADATA sub-type
	"VIDEO_METADATA",        // METADATA sub-type
	"CLOUD_RESOURCE_ID",     // family type, emitted directly by its validator
	"METADATA",              // family type, emitted directly by its validator
	"SOCIAL_MEDIA_CLUSTER",  // SOCIAL_MEDIA cluster consolidation type
	"ITIN",                  // SSN sub-type: the IRS Individual Taxpayer Identification Number (#884)
	"CARD_TRACK_DATA",       // CREDIT_CARD: a whole magnetic-stripe track or EMV tag 57 value (#905)
	"CARD_SECURITY_CODE",    // CREDIT_CARD: a labelled CVV2/CVC2/CID (#905)
	"BR_CPF",                // NATIONAL_ID: Brazil's CPF (#884 Part B)
	"CL_RUT",                // NATIONAL_ID: Chile's RUT/RUN (#884 Part B)
	"AR_CUIL",               // NATIONAL_ID: Argentina's CUIL and personal CUIT (#884 Part B)
	"CA_SIN",                // NATIONAL_ID: Canada's Social Insurance Number (#884 Part B)
	"MX_CURP",               // NATIONAL_ID: Mexico's CURP (#884 Part B)
	"MX_RFC",                // NATIONAL_ID: Mexico's RFC, a person's or a company's tax ID (#884)
	"ES_DNI",                // NATIONAL_ID: Spain's DNI (#1115)
	"ES_NIE",                // NATIONAL_ID: Spain's NIE (#1115)
	"IT_CODICE_FISCALE",     // NATIONAL_ID: Italy's Codice Fiscale (#1115)
	"FI_HETU",               // NATIONAL_ID: Finland's henkilötunnus (#1115)
	"CH_AHV",                // NATIONAL_ID: Switzerland's AHV/AVS number (#1115)
	"PL_PESEL",              // NATIONAL_ID: Poland's PESEL (#1115)
	"DE_STEUER_ID",          // NATIONAL_ID: Germany's Steuerliche Identifikationsnummer (#1115)
	"FR_NIR",                // NATIONAL_ID: France's NIR (#1115)
	"SE_PERSONNUMMER",       // NATIONAL_ID: Sweden's personnummer (#1115)
	"NL_BSN",                // NATIONAL_ID: the Netherlands' BSN (#1115)
	"HR_OIB",                // NATIONAL_ID: Croatia's OIB (#1115)
	"DK_CPR",                // NATIONAL_ID: Denmark's CPR number (#1115)
	"GB_NINO",               // NATIONAL_ID: the UK National Insurance number (#1115)
	"BE_NRN",                // NATIONAL_ID: Belgium's national register number (#1115)
	"NO_FNR",                // NATIONAL_ID: Norway's fødselsnummer (#1115)
	"TR_KIMLIK",             // NATIONAL_ID: Türkiye's T.C. Kimlik Numarası (#1115)
	"BG_EGN",                // NATIONAL_ID: Bulgaria's EGN (#1115)
	"RO_CNP",                // NATIONAL_ID: Romania's CNP (#1115)
	"EE_ISIKUKOOD",          // NATIONAL_ID: Estonia's isikukood (#1115)
	"AU_TFN",                // NATIONAL_ID: Australia's Tax File Number (#1118)
	"AU_ABN",                // NATIONAL_ID: Australia's ABN (#1118)
	"AU_ACN",                // NATIONAL_ID: Australia's ACN (#1118)
	"NZ_IRD",                // NATIONAL_ID: New Zealand's IRD number (#1118)
	"IN_AADHAAR",            // NATIONAL_ID: India's Aadhaar (#1118)
	"IN_PAN",                // NATIONAL_ID: India's PAN (#1118)
	"IN_GSTIN",              // NATIONAL_ID: India's GSTIN (#1118)
	"IN_EPIC",               // NATIONAL_ID: India's voter ID (EPIC) (#1118)
	"SG_NRIC_FIN",           // NATIONAL_ID: Singapore's NRIC and FIN (#1118)
	"TW_NATIONAL_ID",        // NATIONAL_ID: Taiwan's national ID (#1118)
	"HK_HKID",               // NATIONAL_ID: Hong Kong's identity card number (#1118)
	"JP_MY_NUMBER",          // NATIONAL_ID: Japan's My Number (#1118)
	"KR_RRN",                // NATIONAL_ID: South Korea's resident registration number (#1118)
	"CN_RESIDENT_ID",        // NATIONAL_ID: China's resident identity card number (#1118)
	"TH_NATIONAL_ID",        // NATIONAL_ID: Thailand's national ID (#1118)
	"MY_MYKAD",              // NATIONAL_ID: Malaysia's MyKad (#1118)
	"PK_CNIC",               // NATIONAL_ID: Pakistan's CNIC (#1118)
	"ID_NIK",                // NATIONAL_ID: Indonesia's NIK (#1118)
}

// KnownTypes returns every detection type this tool can report, sorted.
//
// Exported so the documentation page and the SARIF rule builder are driven by the
// SAME list. A type that can be reported but has no documentation anchor is a link
// that 404s, which is precisely what this list exists to make impossible.
// kept: the registry inventory the typemeta and documentation tests iterate.
func KnownTypes() []string {
	out := make([]string, len(knownDetectionTypes))
	copy(out, knownDetectionTypes)
	sort.Strings(out)
	return out
}

// knownTypeSet is knownDetectionTypes as a set, built once.
var knownTypeSet = func() map[string]bool {
	m := make(map[string]bool, len(knownDetectionTypes))
	for _, t := range knownDetectionTypes {
		m[t] = true
	}
	return m
}()

// IsKnownType reports whether t is a detection type documented in docs/checks.md.
//
// The SARIF rule builder uses this to decide whether to append an anchor to a
// finding's helpUri. It is deliberately the only consumer that needs to care: an
// unknown type still gets a URI pointing at a committed page, so an incomplete list
// costs anchor precision and never link validity.
func IsKnownType(t string) bool { return knownTypeSet[t] }
