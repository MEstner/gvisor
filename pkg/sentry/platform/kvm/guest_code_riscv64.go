// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

//go:build riscv64

package kvm

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"sort"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/ring0"
	"gvisor.dev/gvisor/pkg/ring0/pagetables"
)

type riscvGuestCodeMapping struct {
	virtual uintptr
	data    []byte
}

// Like physicalRegions, the immutable guest code copies live for the process
// lifetime. All machines share them; the host executable is never modified.
var (
	riscvGuestCodeOnce sync.Once
	riscvGuestCodeErr  error
	riscvGuestCode     []riscvGuestCodeMapping
	riscvGuestSyscalls []uintptr
)

func prepareRiscvGuestCode() error {
	f, err := elf.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer f.Close()
	// A PIE needs load-bias discovery before ELF addresses can be used.
	if f.Type != elf.ET_EXEC || f.Machine != elf.EM_RISCV {
		return fmt.Errorf("RISC-V KVM guest syscall mappings require an ET_EXEC RISC-V binary")
	}
	text := f.Section(".text")
	if text == nil {
		return fmt.Errorf("RISC-V executable has no .text section")
	}
	code, err := text.Data()
	if err != nil {
		return err
	}
	offsets, err := riscvSyscallOffsets(code)
	if err != nil {
		return err
	}
	if len(offsets) == 0 {
		return fmt.Errorf("no RISC-V host syscall instructions found")
	}
	for _, offset := range offsets {
		riscvGuestSyscalls = append(riscvGuestSyscalls, uintptr(text.Addr)+offset)
	}
	var mappingErr error
	patched := 0
	err = applyVirtualRegions(func(vr virtualRegion) {
		if mappingErr != nil || !vr.accessType.Execute {
			return
		}
		first := sort.Search(len(riscvGuestSyscalls), func(i int) bool { return riscvGuestSyscalls[i] >= vr.virtual })
		if first == len(riscvGuestSyscalls) || riscvGuestSyscalls[first] >= vr.virtual+vr.length {
			return
		}
		if vr.accessType.Write || !vr.accessType.Read {
			mappingErr = fmt.Errorf("unsupported RISC-V executable mapping at %#x", vr.virtual)
			return
		}
		data, mmapErr := unix.Mmap(-1, 0, int(vr.length), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
		if mmapErr != nil {
			mappingErr = mmapErr
			return
		}
		copy(data, unsafe.Slice((*byte)(unsafe.Pointer(vr.virtual)), int(vr.length)))
		riscvGuestCode = append(riscvGuestCode, riscvGuestCodeMapping{virtual: vr.virtual, data: data})
		for i := first; i < len(riscvGuestSyscalls) && riscvGuestSyscalls[i] < vr.virtual+vr.length; i++ {
			offset := riscvGuestSyscalls[i] - vr.virtual
			if offset+4 > uintptr(len(data)) || binary.LittleEndian.Uint32(data[offset:]) != riscvEcall {
				mappingErr = fmt.Errorf("ELF syscall instruction differs from live code at %#x", riscvGuestSyscalls[i])
				return
			}
			binary.LittleEndian.PutUint32(data[offset:], riscvEbreak)
			patched++
		}
		mappingErr = unix.Mprotect(data, unix.PROT_READ)
	})
	if err == nil {
		err = mappingErr
	}
	if err == nil && patched != len(riscvGuestSyscalls) {
		err = fmt.Errorf("only %d of %d RISC-V syscall instructions are mapped", patched, len(riscvGuestSyscalls))
	}
	if err != nil {
		for _, mapping := range riscvGuestCode {
			unix.Munmap(mapping.data)
		}
		riscvGuestCode = nil
		return err
	}
	if len(riscvGuestCode) == 0 {
		return fmt.Errorf("RISC-V syscall code is not mapped executable")
	}
	log.Infof("RISC-V KVM: substituted %d host ecalls in %d guest code mappings", len(riscvGuestSyscalls), len(riscvGuestCode))
	return nil
}

func (m *machine) mapRiscvGuestCode(table *pagetables.PageTables, upper bool) {
	for _, mapping := range riscvGuestCode {
		backing := uintptr(unsafe.Pointer(&mapping.data[0]))
		for offset := uintptr(0); offset < uintptr(len(mapping.data)); {
			physical, length, ok := translateToPhysical(backing + offset)
			if !ok {
				panic("RISC-V guest code backing is outside the physical map")
			}
			if remaining := uintptr(len(mapping.data)) - offset; length > remaining {
				length = remaining
			}
			virtual := mapping.virtual + offset
			if upper {
				virtual |= ring0.KernelStartAddress
			}
			// Explicit small mappings force the walker to split existing huge
			// pages even when the new backing has different huge-page alignment.
			for page := uintptr(0); page < length; page += hostarch.PageSize {
				table.Map(hostarch.Addr(virtual+page), hostarch.PageSize, pagetables.MapOpts{AccessType: hostarch.ReadExecute, Global: upper}, physical+page)
			}
			m.mapPhysicalWithReadOnly(physical, length, true)
			offset += length
		}
	}
}

//go:nosplit
func isRiscvGuestSyscall(pc uintptr) bool {
	// Supervisor trampolines can execute through the upper-half alias.
	pc &= ring0.UserspaceSize - 1
	lo, hi := 0, len(riscvGuestSyscalls)
	for lo < hi {
		mid := lo + (hi-lo)/2
		if riscvGuestSyscalls[mid] < pc {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < len(riscvGuestSyscalls) && riscvGuestSyscalls[lo] == pc
}
