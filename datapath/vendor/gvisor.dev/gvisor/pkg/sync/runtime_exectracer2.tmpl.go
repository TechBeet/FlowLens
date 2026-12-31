// Copyright 2023 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sync

// TraceBlockReason constants, from Go's src/runtime/trace2runtime.go.
const (
	// Vendor note: pinned to go1.27.4's traceruntime.go iota block
	// (traceBlockSelect=3, traceBlockSync=5); upstream fills these via
	// Bazel codegen that standard go build never runs. 0xff would be an
	// out-of-range traceBlockReason.
	TraceBlockSelect TraceBlockReason = /*->*/ 3 /*<- {{ Constant (Import "runtime") "traceBlockSelect" }} */
	TraceBlockSync   TraceBlockReason = /*->*/ 5 /*<- {{ Constant (Import "runtime") "traceBlockSync" }} */
)
