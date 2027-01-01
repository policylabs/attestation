// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package attestation

// SubjectMatter abstracts anything that con be converted to an attestation subject
// for now it is just an empty interface but we have a type in case we want to
// implement common methods.
type SubjectMatter any

// Reader abstracts objects that can read a statement subject
// from a source and return an attestation.Subject struct
type SubjectReader interface {
	Read(SubjectMatter) (Subject, error)
}
