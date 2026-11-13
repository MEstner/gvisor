// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package kvm

import (
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostsyscall"
	"runtime"
	"sync/atomic"
	"unsafe"
)

// runVCPU prevents RISC-V guest execution while memory slots are replaced.
// The second check closes the race between checking slotUpdate and entering KVM.
//
//go:noinline
//go:nosplit
func runVCPU(c *vCPU) unix.Errno {
	if runtime.GOARCH != "riscv64" {
		return hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(c.fd), KVM_RUN, 0)
	}
	for {
		for atomic.LoadUint32(&c.machine.slotUpdate) != 0 {
			yield()
		}
		atomic.StoreUint64(&c.machine.runTIDs[c.id], c.tid.Load())
		atomic.AddInt32(&c.machine.activeRuns, 1)
		if atomic.LoadUint32(&c.machine.slotUpdate) == 0 {
			break
		}
		atomic.StoreUint64(&c.machine.runTIDs[c.id], 0)
		atomic.AddInt32(&c.machine.activeRuns, -1)
	}
	errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(c.fd), KVM_RUN, 0)
	atomic.StoreUint64(&c.machine.runTIDs[c.id], 0)
	atomic.AddInt32(&c.machine.activeRuns, -1)
	return errno
}

// quiesceSlots is called with the slot-registration lock held. New KVM_RUN
// calls wait at the gate; existing calls are interrupted by the normal bounce
// signal and follow the existing EINTR handling before trying to reenter.
//
//go:noinline
//go:nosplit
func (m *machine) quiesceSlots() {
	atomic.StoreUint32(&m.slotUpdate, 1)
	for atomic.LoadInt32(&m.activeRuns) != 0 {
		for i := range m.runTIDs {
			tid := atomic.LoadUint64(&m.runTIDs[i])
			if tid != 0 {
				hostsyscall.RawSyscallErrno(unix.SYS_TGKILL, uintptr(pid), uintptr(tid), uintptr(bounceSignal))
			}
		}
		hostsyscall.RawSyscallErrno(unix.SYS_SCHED_YIELD, 0, 0, 0)
	}
}

// publishSlot records a successful registration while the slot lock is held.
//
//go:noinline
//go:nosplit
func (m *machine) publishSlot(i uint32, start, end, virtual uintptr, flags, immutable uint32) unix.Errno {
	m.slotRegion.slot = i
	m.slotRegion.flags = flags
	m.slotRegion.guestPhysAddr = uint64(start)
	m.slotRegion.memorySize = uint64(end - start)
	m.slotRegion.userspaceAddr = uint64(virtual)
	if errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(m.fd), KVM_SET_USER_MEMORY_REGION, uintptr(unsafe.Pointer(&m.slotRegion))); errno != 0 {
		return errno
	}
	atomic.StoreUintptr(&m.usedSlotVirtuals[i], virtual)
	atomic.StoreUint32(&m.usedSlotFlags[i], flags)
	atomic.StoreUint32(&m.immutableSlots[i], immutable)
	atomic.StoreUintptr(&m.usedSlotStarts[i], start)
	atomic.StoreUintptr(&m.usedSlotEnds[i], end)
	return 0
}

// reconcileSlot replaces only the intersecting range. KVM disallows changing
// KVM_MEM_READONLY on an existing slot, so deletion/recreation is necessary.
// All vCPUs are outside KVM for the entire operation, preventing transient MMIO
// exits in the gap. Prefix/suffix slots retain their original permissions.
//
//go:noinline
//go:nosplit
func (m *machine) reconcileSlot(physical, requestedEnd uintptr, readOnly, immutable bool) uintptr {
	slots := m.nextSlot.Swap(^uint32(0))
	for slots == ^uint32(0) {
		yield()
		slots = m.nextSlot.Swap(^uint32(0))
	}
	end := physical
	for i := uint32(0); i < slots; i++ {
		if physical < m.usedSlotStarts[i] || physical >= m.usedSlotEnds[i] {
			continue
		}
		end = m.usedSlotEnds[i]
		if end > requestedEnd {
			end = requestedEnd
		}
		flags := uint32(0)
		if readOnly {
			flags = _KVM_MEM_READONLY
		}
		if m.immutableSlots[i] != 0 && !readOnly {
			throw("writable mmap overlaps immutable guest code")
		}
		if m.usedSlotFlags[i] == flags && (!immutable || (physical == m.usedSlotStarts[i] && end == m.usedSlotEnds[i])) {
			if immutable {
				atomic.StoreUint32(&m.immutableSlots[i], 1)
			}
			break
		}
		slots = m.replaceSlot(i, slots, physical, end, flags, immutable)
		break
	}
	m.nextSlot.Store(slots)
	if end == physical {
		throw("KVM slot disappeared during reconciliation")
	}
	return end
}

//go:noinline
//go:nosplit
func (m *machine) replaceSlot(i, slots uint32, start, end uintptr, flags uint32, immutable bool) uint32 {
	s := &m.slotSplit
	s.oldStart = m.usedSlotStarts[i]
	s.oldEnd = m.usedSlotEnds[i]
	s.virtual = m.usedSlotVirtuals[i]
	s.oldFlags = m.usedSlotFlags[i]
	s.oldImmutable = m.immutableSlots[i]
	s.extra = 0
	if s.oldStart < start {
		s.extra++
	}
	if end < s.oldEnd {
		s.extra++
	}
	if int(slots+s.extra) > m.maxSlots {
		throw("no KVM slots for protection split")
	}
	m.quiesceSlots()
	m.slotRegion.slot = i
	m.slotRegion.flags = 0
	m.slotRegion.guestPhysAddr = uint64(s.oldStart)
	m.slotRegion.memorySize = 0
	m.slotRegion.userspaceAddr = 0
	if errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(m.fd), KVM_SET_USER_MEMORY_REGION, uintptr(unsafe.Pointer(&m.slotRegion))); errno != 0 {
		throw("delete KVM slot for protection change failed")
	}
	if s.oldStart < start {
		if m.publishSlot(slots, s.oldStart, start, s.virtual, s.oldFlags, s.oldImmutable) != 0 {
			throw("register replacement KVM slot failed")
		}
		slots++
	}
	if end < s.oldEnd {
		if m.publishSlot(slots, end, s.oldEnd, s.virtual+end-s.oldStart, s.oldFlags, s.oldImmutable) != 0 {
			throw("register replacement KVM slot failed")
		}
		slots++
	}
	if immutable {
		s.oldImmutable = 1
	}
	if m.publishSlot(i, start, end, s.virtual+start-s.oldStart, flags, s.oldImmutable) != 0 {
		throw("register replacement KVM slot failed")
	}
	atomic.StoreUint32(&m.slotUpdate, 0)
	return slots
}

type slotSplitState struct {
	oldStart, oldEnd, virtual     uintptr
	oldFlags, oldImmutable, extra uint32
}
