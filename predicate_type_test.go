// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package attestation

import (
	"slices"
	"testing"
)

const (
	testVexPatch = "https://openvex.dev/ns/v0.2.0"
	testSPDX     = "https://spdx.dev/Document"
	testSPDX3    = "https://spdx.dev/Document/v3"
	testDraft    = "https://example.com/p/v1-draft"
)

func TestPredicateTypeSplit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		sut     PredicateType
		base    PredicateType
		version []int
	}{
		{"slash-major", "https://slsa.dev/provenance/v1", "https://slsa.dev/provenance", []int{1}},
		{"slash-minor", "https://slsa.dev/provenance/v0.2", "https://slsa.dev/provenance", []int{0, 2}},
		{"slash-patch", testVexPatch, "https://openvex.dev/ns", []int{0, 2, 0}},
		{"at-major", "https://ossf.github.io/osv-schema/results@v1", "https://ossf.github.io/osv-schema/results", []int{1}},
		{"at-patch", "https://ossf.github.io/osv-schema/results@v1.6.7", "https://ossf.github.io/osv-schema/results", []int{1, 6, 7}},
		{"no-version", testSPDX, testSPDX, nil},
		{"file-name", "http://github.com/carabiner-dev/snappy/specs/repo.yaml", "http://github.com/carabiner-dev/snappy/specs/repo.yaml", nil},
		{"qualified", "https://example.com/source-provenance/v1-draft", "https://example.com/source-provenance/v1-draft", nil},
		{"four-components", "https://example.com/pred/v1.2.3.4", "https://example.com/pred/v1.2.3.4", nil},
		{"version-inside", "https://example.com/v1/pred", "https://example.com/v1/pred", nil},
		{"no-v", "https://example.com/pred/1.0", "https://example.com/pred/1.0", nil},
		{"only-version", "/v1", "/v1", nil},
		{"out-of-range", "https://example.com/pred/v99999999999999999999", "https://example.com/pred/v99999999999999999999", nil},
		{"empty", "", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base, version := tc.sut.Split()
			if base != tc.base {
				t.Errorf("base: got %q, want %q", base, tc.base)
			}
			if !slices.Equal(version, tc.version) {
				t.Errorf("version: got %v, want %v", version, tc.version)
			}
		})
	}
}

func TestPredicateTypeMatches(t *testing.T) {
	t.Parallel()
	const osv = "https://ossf.github.io/osv-schema/results"
	for _, tc := range []struct {
		name   string
		want   PredicateType
		other  PredicateType
		expect bool
	}{
		{"identical", osv + "@v1.6.7", osv + "@v1.6.7", true},
		{"identical-no-version", testSPDX, testSPDX, true},
		{"identical-qualified", testDraft, testDraft, true},
		{"major-matches-minor", osv + "@v1", osv + "@v1.6", true},
		{"major-matches-patch", osv + "@v1", osv + "@v1.6.7", true},
		{"minor-matches-patch", osv + "@v1.6", osv + "@v1.6.7", true},
		{"minor-differs", osv + "@v1.6", osv + "@v1.7", false},
		{"major-differs", osv + "@v1", osv + "@v2.0", false},
		{"patch-differs", osv + "@v1.6.7", osv + "@v1.6.8", false},
		{"more-precise-than-other", osv + "@v1.6", osv + "@v1", false},
		{"component-not-string-prefix", osv + "@v1", osv + "@v10", false},
		{"minor-not-string-prefix", osv + "@v1.6", osv + "@v1.60", false},
		{"leading-zeros", osv + "@v1.06", osv + "@v1.6.7", true},
		{"separator-at-vs-slash", osv + "@v1", osv + "/v1", true},
		{"separator-slash-vs-at", osv + "/v1", osv + "@v1.6.7", true},
		{"zero-minor-matches-patch", "https://openvex.dev/ns/v0.2", testVexPatch, true},
		{"bare-zero-matches-itself", "https://openvex.dev/ns/v0", "https://openvex.dev/ns@v0", true},
		{"bare-zero-is-no-major", "https://openvex.dev/ns/v0", testVexPatch, false},
		{"zero-minor-differs", "https://slsa.dev/provenance/v0.1", "https://slsa.dev/provenance/v0.2", false},
		{"no-version-wanted", testSPDX, testSPDX3, false},
		{"no-version-carried", testSPDX3, testSPDX, false},
		{"base-differs", "https://slsa.dev/provenance/v1", "https://slsa.dev/verification_summary/v1", false},
		{"base-case-sensitive", testSPDX3, "https://spdx.dev/document/v3", false},
		{"qualified-is-no-version", "https://example.com/p/v1", testDraft, false},
		{"empty-wanted", "", osv + "@v1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.want.Matches(tc.other); got != tc.expect {
				t.Errorf("%q.Matches(%q): got %v, want %v", tc.want, tc.other, got, tc.expect)
			}
		})
	}
}
