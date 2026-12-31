// Copyright 2020 The gVisor Authors.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the file
// https://developers.google.com/open-source/licenses/bsd.

//go:build amd64

package sync

// FlowLens vendor patch: gvisor upstream ships this file together with the
// bazel-rendered assembly template runtime_spinning_amd64.tmpl.s (contains
// `{{ Offset ... }}` placeholders that the Go toolchain cannot assemble).
// The go toolchain build cannot render that template, so wake suppression is
// disabled on amd64 exactly as it already is on every other architecture
// (see runtime_other.go). All call sites guard on supportsWakeSuppression,
// so this is behaviour-preserving apart from losing the optimization.
const supportsWakeSuppression = false

func preGoReadyWakeSuppression()  {} // Never called.
func postGoReadyWakeSuppression() {} // Never called.
