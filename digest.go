// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package attestation

import "slices"

// Names of the digest algorithms the id of a git object is stated under,
// as in-toto spells them.
const (
	algorithmSHA1   = "sha1"
	algorithmSHA256 = "sha256"
)

// gitObjectAlgorithms are in-toto's names for the id of a git object, one
// for each kind of object.
var gitObjectAlgorithms = []string{"gitBlob", "gitCommit", "gitTag", "gitTree"}

// Lengths, in hex digits, of the two hashes git names its objects by.
const (
	sha1HexLength   = 40
	sha256HexLength = 64
)

// EquivalentDigestAlgorithms returns the algorithms a digest may be stated
// under and still be the same digest: the algorithm given first, then its
// counterparts.
//
// The id of a git object is the hash of the object: a SHA-1 or, in a
// repository of that object format, a SHA-256. Tools state it either way,
// gitCommit:abc or sha1:abc. So the algorithm of a kind of git object
// (gitCommit, gitTree, gitBlob, gitTag) is also the plain hash its value
// has the length of, and a plain sha1 or sha256 of a full length is also
// each of the git algorithms.
//
// One kind of git object is not another: a commit and a tree have
// different ids. A value that is not a full hash (an abbreviated id, a
// placeholder) is of its own algorithm alone, and so is every algorithm
// but these. Names are matched as in-toto spells them.
func EquivalentDigestAlgorithms(algo, value string) []string {
	plain := plainHashOf(value)
	switch {
	case plain == "":
		return []string{algo}
	case slices.Contains(gitObjectAlgorithms, algo):
		return []string{algo, plain}
	case algo == plain:
		return append([]string{algo}, gitObjectAlgorithms...)
	default:
		return []string{algo}
	}
}

// DigestMatchOptions control how two sets of digests are compared.
type DigestMatchOptions struct {
	// GitDigestEquivalence matches the id of a git object with the plain
	// hash it is, whichever way each set states it (see
	// EquivalentDigestAlgorithms).
	GitDigestEquivalence bool
}

// DigestSetsMatch says if two sets of digests (algorithm to value) are of
// the same thing: what is looked for and what a subject states.
//
// Every algorithm the two have in common must have the same value, and
// they must agree on one digest at least. Two sets with no algorithm in
// common agree on none, unless GitDigestEquivalence is set and a digest of
// one is in the other under an equivalent algorithm: a commit looked for
// as sha1 and stated as gitCommit. An equivalent algorithm only ever adds
// an agreement: the values of two different algorithms that differ say
// nothing, as a file's sha1 and a tree's id are of different things.
func DigestSetsMatch(wanted, actual map[string]string, opts DigestMatchOptions) bool {
	agree := false
	for algo, want := range wanted {
		got, ok := actual[algo]
		if !ok {
			continue
		}
		if got != want {
			return false
		}
		agree = true
	}
	if agree || !opts.GitDigestEquivalence {
		return agree
	}

	for algo, want := range wanted {
		for _, other := range EquivalentDigestAlgorithms(algo, want)[1:] {
			if got, ok := actual[other]; ok && got == want {
				return true
			}
		}
	}
	return false
}

// plainHashOf names the hash a value is a full digest of by its length,
// sha1 or sha256, and is empty for anything else.
func plainHashOf(value string) string {
	for _, c := range value {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return ""
		}
	}
	switch len(value) {
	case sha1HexLength:
		return algorithmSHA1
	case sha256HexLength:
		return algorithmSHA256
	default:
		return ""
	}
}
