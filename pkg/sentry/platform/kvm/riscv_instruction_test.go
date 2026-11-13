// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

package kvm

import (
	"reflect"
	"testing"
)

func TestRiscvSyscallOffsets(t *testing.T) {
	for _, test := range []struct {
		name string
		code []byte
		want []uintptr
		bad  bool
	}{
		{"mixed widths", []byte{1, 0, 0x73, 0, 0, 0, 1, 0, 0x73, 0, 0, 0}, []uintptr{2, 8}, false},
		// A syscall-looking halfword in a 32-bit instruction is not a boundary.
		{"embedded halfword", []byte{0x13, 0, 0x73, 0, 0, 0}, nil, false},
		{"breakpoint", []byte{0x73, 0, 0x10, 0}, nil, false},
		{"truncated halfword", []byte{0x73}, nil, true},
		{"truncated word", []byte{0x73, 0}, nil, true},
		{"long instruction", []byte{0x1f, 0, 0, 0, 0, 0}, nil, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := riscvSyscallOffsets(test.code)
			if (err != nil) != test.bad || !reflect.DeepEqual(got, test.want) {
				t.Fatalf("got %v, %v; want %v, error=%t", got, err, test.want, test.bad)
			}
		})
	}
}
