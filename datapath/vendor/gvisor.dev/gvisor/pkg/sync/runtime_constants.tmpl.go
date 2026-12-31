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

// Values for the reason argument to gopark, from Go's src/runtime/runtime2.go.
//
// Vendor note: upstream generates these via Bazel codegen from the
// /*->*/ 0xff /*<- ... */ placeholders. Standard go build does not run
// that codegen, so the values are pinned here to go1.27.4's runtime2.go
// (waitReasonSelect=18, waitReasonChanReceive=19, waitReasonSemacquire=13,
// waitReasonSyncCondWait=21). Leaving them as 0xff (=255) writes an
// out-of-range waitreason into G, which makes the GC's scanstack fatal
// with "index out of range" on isWaitingForSuspendG[w].
const (
	WaitReasonSelect      uint8 = /*->*/ 18 /*<- {{ Constant (Import "runtime") "waitReasonSelect" }} */
	WaitReasonChanReceive uint8 = /*->*/ 19 /*<- {{ Constant (Import "runtime") "waitReasonChanReceive" }} */
	WaitReasonSemacquire  uint8 = /*->*/ 13 /*<- {{ Constant (Import "runtime") "waitReasonSemacquire" }} */

	// WaitReasonSyncCondWait is the reason that sync.Cond.Wait parks with.
	//
	// It is one of the few reasons that testing/synctest considers to be
	// durably blocking, so goroutines that park with it don't prevent a
	// synctest bubble from becoming idle and advancing its fake clock. It is
	// for primitives that, like sync.Cond, park a goroutine until some other
	// goroutine explicitly wakes it.
	WaitReasonSyncCondWait uint8 = /*->*/ 21 /*<- {{ Constant (Import "runtime") "waitReasonSyncCondWait" }} */
)
