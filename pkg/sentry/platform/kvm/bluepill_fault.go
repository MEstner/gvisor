// Copyright 2018 The gVisor Authors.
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

package kvm

import (
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/hostsyscall"
)

var (
	// faultBlockSize is the size used for servicing memory faults.
	//
	// This should be large enough so that the total number of slots
	// required to cover the 47-bit virtual address space does not exceed
	// the KVM slot limit (e.g. 32764). Linux doesn't allocate virtual
	// address space above 47-bit by default.
	// It must be small enough to limit the memory overhead associated with
	// KVM slot allocation. For example, using a 46-bit address space
	// results in an overhead of ~250 MB.
	faultBlockSize = uintptr(8 << 30)

	// faultBlockMask is the mask for the fault blocks.
	//
	// This must be typed to avoid overflow complaints (ugh).
	faultBlockMask = ^uintptr(faultBlockSize - 1)
)

// yield yields the CPU.
//
//go:nosplit
func yield() {
	hostsyscall.RawSyscallErrno(unix.SYS_SCHED_YIELD, 0, 0, 0)
}

// calculateBluepillFault calculates the fault address range.
//
//go:nosplit
func calculateBluepillFault(physical uintptr) (virtualStart, physicalStart, length uintptr, pr *physicalRegion) {
	alignedPhysical := physical &^ uintptr(hostarch.PageSize-1)
	for i, pr := range physicalRegions {
		end := pr.physical + pr.length
		if physical < pr.physical || physical >= end {
			continue
		}

		// Adjust the block to match our size.
		physicalStart = pr.physical + (alignedPhysical-pr.physical)&faultBlockMask
		virtualStart = pr.virtual + (physicalStart - pr.physical)
		physicalEnd := physicalStart + faultBlockSize
		if physicalEnd > end {
			physicalEnd = end
		}
		length = physicalEnd - physicalStart
		return virtualStart, physicalStart, length, &physicalRegions[i]
	}

	return 0, 0, 0, nil
}

//go:nosplit
func (m *machine) mapMemorySlot(virtualStart, physicalStart, length uintptr, readOnly, immutable bool) bool {
	// Set the KVM slot.
	//
	// First, we need to acquire the exclusive right to set a slot.  See
	// machine.nextSlot for information about the protocol.
	slot := m.nextSlot.Swap(^uint32(0))
	for slot == ^uint32(0) {
		yield() // Race with another call.
		slot = m.nextSlot.Swap(^uint32(0))
	}
	flags := _KVM_MEM_FLAGS_NONE
	if readOnly {
		flags |= _KVM_MEM_READONLY
	}
	m.slotRegion.slot = slot
	m.slotRegion.flags = flags
	m.slotRegion.guestPhysAddr = uint64(physicalStart)
	m.slotRegion.memorySize = uint64(length)
	m.slotRegion.userspaceAddr = uint64(virtualStart)
	errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(m.fd), KVM_SET_USER_MEMORY_REGION, uintptr(unsafe.Pointer(&m.slotRegion)))
	if errno == 0 {
		// Record the complete physical range represented by this slot.
		if immutable {
			atomic.StoreUint32(&m.immutableSlots[slot], 1)
		}
		atomic.StoreUint32(&m.usedSlotFlags[slot], flags)
		atomic.StoreUintptr(&m.usedSlotVirtuals[slot], virtualStart)
		atomic.StoreUintptr(&m.usedSlotStarts[slot], physicalStart)
		atomic.StoreUintptr(&m.usedSlotEnds[slot], physicalStart+length)

		m.nextSlot.Store(slot + 1)
		return true
	}

	// Release our slot (still available).
	m.nextSlot.Store(slot)

	switch errno {
	case unix.EEXIST:
		// The region already exists. It's possible that we raced with
		// another vCPU here. We just revert nextSlot and return true,
		// because the caller rechecks coverage before retrying.
		return false
	case unix.EINVAL:
		throw("set memory region failed; out of slots")
	case unix.ENOMEM:
		throw("set memory region failed: out of memory")
	case unix.EFAULT:
		throw("set memory region failed: invalid physical range")
	default:
		printHex(memorySlotErrorTitle, uint64(errno))
		throw("set memory region failed: unknown reason")
	}

	throw("unreachable")
	return false
}

var memorySlotErrorTitle = []byte("set memory region failed:")
