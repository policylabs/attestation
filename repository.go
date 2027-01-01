// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package attestation

import (
	"context"
	"errors"
)

var (
	ErrFetcherMethodNotImplemented = errors.New("fetching method not implemented")
	ErrStorerMethodNotImplemented  = errors.New("storing method not implemented")
)

// Repository is an abstraction of a system that can store attestations, serve
// them or both.
// Repositories can express their capabilities by implementing the Storer and/or
// Fetcher interfaces and their specialized variants.
type Repository interface{} //nolint:iface // To be implemented

// AttestationFetcher is the the trait that repositories that can fetch
// attestations must implement
type Fetcher interface {
	Fetch(context.Context, FetchOptions) ([]Envelope, error)
}

// FetcherBySubject is a fetcher that can filter natively by subject hashes.
type FetcherBySubject interface {
	FetchBySubject(context.Context, FetchOptions, []Subject) ([]Envelope, error)
}

// FetcherByPredicateType is a fetcher that can filter natively by predictae types.
type FetcherByPredicateType interface {
	FetchByPredicateType(context.Context, FetchOptions, []PredicateType) ([]Envelope, error)
}

// FetcherByPredicateTypeAndSubject is a fetcher that can filter natively by
// predictae types and subject.
type FetcherByPredicateTypeAndSubject interface {
	FetchByPredicateTypeAndSubject(context.Context, FetchOptions, []PredicateType, []Subject) ([]Envelope, error)
}

// Storer is a repository that can store attestations
type Storer interface {
	Store(context.Context, StoreOptions, []Envelope) error
}

// FetchOptions control how attestations are retrieved from a Fetcher. All
// repositories implementing the Fetcher interface are expected to honor FetchOptions.
type FetchOptions struct {
	// Maximum number of attestations to return
	Limit int

	// Limit data reads to this size (bytes per attestation)
	MaxReadSize int64

	// Apply query after fetching attestations
	Query *Query

	// KeepContent asks the repository backend to keep the raw data of each
	// attestation as it was read in the content field of its predicate's
	// origin resource descriptor. The digest of the origin is that of the
	// content.
	//
	// Must be off by default: it holds every attestation in memory twice.
	KeepContent bool

	// GitDigestEquivalence asks a repository that fetches by subject to
	// return also the attestations that state the id of a git object the
	// other way: a commit looked for as sha1 and stated as gitCommit, or
	// the reverse (see EquivalentDigestAlgorithms). The subjects are given
	// to the repository as they were asked for: it is the repository that
	// knows how its source is best asked. One whose source matches both
	// ways itself has nothing to do; one that reads what is there and
	// filters it matches with DigestSetsMatch; one that asks a source for
	// exact digests asks for the equivalent ones too.
	GitDigestEquivalence bool
}

// StoreOptions control how attestations are stored in the storer. All repositories
// implementing the Storer interface are expected to honor StoreOptions.
type StoreOptions struct{}
