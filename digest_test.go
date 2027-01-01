// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package attestation

import (
	"strings"
	"testing"
)

// Names of algorithms and a value the tests use.
const (
	sha1Algo    = algorithmSHA1
	gitCommit   = "gitCommit"
	gitTree     = "gitTree"
	gitBlob     = "gitBlob"
	gitTag      = "gitTag"
	abbreviated = "a1a1a1a"
)

func TestEquivalentDigestAlgorithms(t *testing.T) {
	t.Parallel()
	sha1 := strings.Repeat("a1", 20)
	sha256 := strings.Repeat("b2", 32)
	git := strings.Join(gitObjectAlgorithms, " ")

	for _, tc := range []struct {
		name, algo, value, want string
	}{
		{"a commit in sha1", gitCommit, sha1, gitCommit + " " + sha1Algo},
		{"a commit in sha256", gitCommit, sha256, gitCommit + " " + sha256Algo},
		{"a tree", gitTree, sha1, gitTree + " " + sha1Algo},
		{"a blob in sha256", gitBlob, sha256, gitBlob + " " + sha256Algo},
		{"a tag", gitTag, sha1, gitTag + " " + sha1Algo},
		{"a sha1", sha1Algo, sha1, sha1Algo + " " + git},
		{"a sha256", sha256Algo, sha256, sha256Algo + " " + git},
		{"a sha1 in capitals", sha1Algo, strings.ToUpper(sha1), sha1Algo + " " + git},
		{"a sha256 the length of a sha1", sha256Algo, sha1, sha256Algo},
		{"a sha1 the length of a sha256", sha1Algo, sha256, sha1Algo},
		{"another algorithm of the length", sha512Algo, sha256, sha512Algo},
		{"an abbreviated commit", gitCommit, abbreviated, gitCommit},
		{"an abbreviated sha1", sha1Algo, abbreviated, sha1Algo},
		{"a value that is not hex", sha1Algo, strings.Repeat("zz", 20), sha1Algo},
		{"no value", gitCommit, "", gitCommit},
		{"a name in another case is another algorithm", "gitcommit", sha1, "gitcommit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := strings.Join(EquivalentDigestAlgorithms(tc.algo, tc.value), " "); got != tc.want {
				t.Errorf("EquivalentDigestAlgorithms(%s, %s) = %s, want %s", tc.algo, tc.value, got, tc.want)
			}
		})
	}
}

func TestDigestSetsMatch(t *testing.T) {
	t.Parallel()
	sha1 := strings.Repeat("a1", 20)
	otherSHA1 := strings.Repeat("c3", 20)
	sha256 := strings.Repeat("b2", 32)
	otherSHA256 := strings.Repeat("d4", 32)

	for _, tc := range []struct {
		name           string
		wanted, actual map[string]string
		// strict is the answer without the equivalence, equivalent with it.
		strict, equivalent bool
	}{
		{
			name:   "the same digest",
			wanted: map[string]string{sha256Algo: sha256}, actual: map[string]string{sha256Algo: sha256},
			strict: true, equivalent: true,
		},
		{
			name:   "another value",
			wanted: map[string]string{sha256Algo: sha256}, actual: map[string]string{sha256Algo: otherSHA256},
		},
		{
			name:   "one in common that agrees, among others",
			wanted: map[string]string{sha256Algo: sha256, sha512Algo: "ff"}, actual: map[string]string{sha256Algo: sha256, sha1Algo: sha1},
			strict: true, equivalent: true,
		},
		{
			name:   "one in common that agrees and one that does not",
			wanted: map[string]string{sha256Algo: sha256, sha1Algo: sha1}, actual: map[string]string{sha256Algo: sha256, sha1Algo: otherSHA1},
		},
		{
			name:   "nothing in common",
			wanted: map[string]string{sha256Algo: sha256}, actual: map[string]string{sha512Algo: "ff"},
		},
		{
			name:   "a commit looked for as sha1",
			wanted: map[string]string{sha1Algo: sha1}, actual: map[string]string{gitCommit: sha1},
			equivalent: true,
		},
		{
			name:   "a sha1 looked for as a commit",
			wanted: map[string]string{gitCommit: sha1}, actual: map[string]string{sha1Algo: sha1},
			equivalent: true,
		},
		{
			name:   "a sha256 commit looked for as sha256",
			wanted: map[string]string{sha256Algo: sha256}, actual: map[string]string{gitCommit: sha256},
			equivalent: true,
		},
		{
			name:   "a sha256 looked for as a commit",
			wanted: map[string]string{gitCommit: sha256}, actual: map[string]string{sha256Algo: sha256},
			equivalent: true,
		},
		{
			name:   "a tree looked for as sha1",
			wanted: map[string]string{sha1Algo: sha1}, actual: map[string]string{gitTree: sha1},
			equivalent: true,
		},
		{
			name:   "a blob looked for as a blob's sha256",
			wanted: map[string]string{gitBlob: sha256}, actual: map[string]string{sha256Algo: sha256},
			equivalent: true,
		},
		{
			name:   "a tag looked for as sha1",
			wanted: map[string]string{sha1Algo: sha1}, actual: map[string]string{gitTag: sha1},
			equivalent: true,
		},
		{
			name:   "a tree looked for as a commit",
			wanted: map[string]string{gitCommit: sha1}, actual: map[string]string{gitTree: sha1},
		},
		{
			name:   "a commit of another value",
			wanted: map[string]string{sha1Algo: sha1}, actual: map[string]string{gitCommit: otherSHA1},
		},
		{
			name:   "a sha1 commit looked for as sha256",
			wanted: map[string]string{sha256Algo: sha1}, actual: map[string]string{gitCommit: sha1},
		},
		{
			name:   "an abbreviated commit",
			wanted: map[string]string{sha1Algo: abbreviated}, actual: map[string]string{gitCommit: abbreviated},
		},
		{
			name:   "a value in another case",
			wanted: map[string]string{sha1Algo: strings.ToUpper(sha1)}, actual: map[string]string{gitCommit: sha1},
		},
		{
			name:   "an algorithm in common that differs is not mended by an equivalent one",
			wanted: map[string]string{sha1Algo: sha1}, actual: map[string]string{sha1Algo: otherSHA1, gitCommit: sha1},
		},
		{
			name:   "two algorithms that differ say nothing against an agreement",
			wanted: map[string]string{gitCommit: sha1, sha256Algo: sha256}, actual: map[string]string{sha1Algo: otherSHA1, sha256Algo: sha256},
			strict: true, equivalent: true,
		},
		{
			name:   "a commit beside an artifact's digest, stated as sha1",
			wanted: map[string]string{gitCommit: sha1, sha256Algo: sha256}, actual: map[string]string{sha1Algo: sha1},
			equivalent: true,
		},
		{name: "nothing looked for", wanted: nil, actual: map[string]string{sha1Algo: sha1}},
		{name: "nothing stated", wanted: map[string]string{sha1Algo: sha1}, actual: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := DigestSetsMatch(tc.wanted, tc.actual, DigestMatchOptions{}); got != tc.strict {
				t.Errorf("without the equivalence: %v, want %v", got, tc.strict)
			}
			if got := DigestSetsMatch(tc.wanted, tc.actual, DigestMatchOptions{GitDigestEquivalence: true}); got != tc.equivalent {
				t.Errorf("with the equivalence: %v, want %v", got, tc.equivalent)
			}
			// What is looked for and what is stated can change places.
			if got := DigestSetsMatch(tc.actual, tc.wanted, DigestMatchOptions{GitDigestEquivalence: true}); got != tc.equivalent {
				t.Errorf("with the equivalence, the other way round: %v, want %v", got, tc.equivalent)
			}
		})
	}
}
