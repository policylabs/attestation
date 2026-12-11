// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package attestation

import (
	"regexp"
	"strconv"
	"strings"
)

// typeVersionRegex splits a predicate type into its base and a trailing
// version: a "/" or "@" separator, a "v" and one to three numeric components.
var typeVersionRegex = regexp.MustCompile(`^(.+?)[/@]v([0-9]+(?:\.[0-9]+){0,2})$`)

// Split returns the base of the predicate type and the components of its
// trailing version, as in "https://slsa.dev/provenance/v1" or
// "https://ossf.github.io/osv-schema/results@v1.6.7". The separator before
// the version is not part of either: both spellings yield the same base and
// version. Types that do not end in a numeric version (none at all, or a
// qualified one such as "v1-draft") return themselves and no version.
func (pt PredicateType) Split() (base PredicateType, version []int) {
	m := typeVersionRegex.FindStringSubmatch(string(pt))
	if m == nil {
		return pt, nil
	}
	parts := strings.Split(m[2], ".")
	version = make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			// Out of range: not a version we can reason about.
			return pt, nil
		}
		version = append(version, n)
	}
	return PredicateType(m[1]), version
}

// Matches reports whether a predicate of the type other satisfies a request
// for the type pt. It is not symmetric: pt is the type wanted (by a policy,
// a filter) and other is the type an attestation carries.
//
// The in-toto attestation spec versions types with SemVer, names only the
// major version in the type URI and holds that a message is semantically
// correct, though possibly incomplete, when parsed as any other version of
// the same major. It defines no way to write a more precise version nor how
// to match one, so the rules here are a convention built on that model:
//
//   - Identical strings always match.
//   - Otherwise both types need a numeric version and the same base. The
//     separator is not significant: "/v1" and "@v1" are the same version.
//   - The wanted version must be a prefix, by component, of the other:
//     "results@v1" matches "results@v1.6.7" and "results@v1.6" matches
//     "results@v1.6.7", but "results@v1.6" matches neither "results@v1.7"
//     nor "results@v1", which promises less than what is wanted.
//   - Each 0.x counts as a major version of its own, as the spec has it, so
//     "v0" does not reach "v0.2": it only matches "v0".
//   - A type without a version only matches itself. It does not stand for
//     all of its versions, as those may be incompatible majors.
func (pt PredicateType) Matches(other PredicateType) bool {
	if pt == other {
		return true
	}
	wantBase, want := pt.Split()
	otherBase, got := other.Split()
	if want == nil || got == nil || wantBase != otherBase {
		return false
	}
	if len(want) > len(got) {
		return false
	}
	for i := range want {
		if want[i] != got[i] {
			return false
		}
	}
	// A bare v0 names no major version: every 0.x is one.
	if want[0] == 0 && len(want) == 1 && len(got) > 1 {
		return false
	}
	return true
}
