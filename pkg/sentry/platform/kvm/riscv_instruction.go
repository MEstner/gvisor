// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

package kvm

import (
	"encoding/binary"
	"fmt"
)

const (
	riscvEcall  = uint32(0x00000073)
	riscvEbreak = uint32(0x00100073)
)

// riscvSyscallOffsets walks instructions, rather than matching bytes that may
// occur inside another instruction. code must start at an instruction boundary.
func riscvSyscallOffsets(code []byte) ([]uintptr, error) {
	var offsets []uintptr
	for offset := 0; offset < len(code); {
		if len(code)-offset < 2 {
			return nil, fmt.Errorf("truncated RISC-V instruction at %#x", offset)
		}
		half := binary.LittleEndian.Uint16(code[offset:])
		length := 2
		if half&3 == 3 {
			length = 4
			if half&0x1f == 0x1f {
				// Go's RISC-V backend emits only 16- and 32-bit instructions.
				return nil, fmt.Errorf("unsupported long RISC-V instruction at %#x", offset)
			}
		}
		if len(code)-offset < length {
			return nil, fmt.Errorf("truncated RISC-V instruction at %#x", offset)
		}
		if length == 4 && binary.LittleEndian.Uint32(code[offset:]) == riscvEcall {
			offsets = append(offsets, uintptr(offset))
		}
		offset += length
	}
	return offsets, nil
}
