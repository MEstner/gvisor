// Copyright 2019 The gVisor Authors.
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

//go:build riscv64
// +build riscv64

package kvm

import (
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostsyscall"
	"gvisor.dev/gvisor/pkg/ring0"
	"gvisor.dev/gvisor/pkg/sentry/arch"
)

// bluepillArchHandleRunEIO handles QEMU nested-KVM malformed MMIO faults.
// QEMU reports the aligned synthetic store as GPA+6, so Linux KVM rejects it
// with EIO before producing KVM_EXIT_MMIO. CPU.Registers already contains the
// host context to restore.
//
//go:nosplit
func bluepillArchHandleRunEIO(c *vCPU, context unsafe.Pointer) bool {
	printHex([]byte("RISC-V KVM_RUN failed with EIO:"), uint64(c.fd))
	return false
}

// fpRegsPtr returns a fpState for the given address.
//
//go:nosplit
func fpRegsPtr(addr *byte) *arch.FpState {
	return (*arch.FpState)(unsafe.Pointer(addr))
}

// dieArchSetup initializes the state for dieTrampoline.
//
// The riscv64 dieTrampoline requires the vCPU to be set in A1, and the last PC
// to be in A0. The trampoline then simulates a call to dieHandler from the
// provided PC.
//
//go:nosplit
func (c *vCPU) dieArchSetup(context *arch.SignalContext64, guestRegs *userRegs, dumpExitReason bool) {
	// If the vCPU is in user mode, we set the stack to the stored stack
	// value in the vCPU itself. We don't want to unwind the user stack.
	if guestRegs.Sstatus&ring0.SPPMask == 0 {
		regs := c.CPU.Registers()
		context.Regs[10] = regs.Regs[0]
		context.Regs[2] = regs.Regs[2]
	} else {
		context.Regs[10] = guestRegs.Regs.Regs[0]
		context.Regs[2] = guestRegs.Regs.Regs[2]
	}
	context.Regs[11] = uint64(uintptr(unsafe.Pointer(c)))
	context.Regs[0] = uint64(dieTrampolineAddr)
}

// bluepillArchFpContext returns the arch-specific fpsimd context.
//
//go:nosplit
func bluepillArchFpContext(context unsafe.Pointer) *arch.FpState {
	return &((*arch.SignalContext64)(context).FpRegs)
}

// getHypercallID returns hypercall ID.
//
//go:nosplit
func getHypercallID(addr uintptr) int {
	printHex([]byte("MMIO physical:"), uint64(addr))
	printHex(
		[]byte("RISC-V hypercall base:"),
		uint64(riscv64HypercallMMIOBase),
	)

	if addr < riscv64HypercallMMIOBase ||
		addr >= riscv64HypercallMMIOBase+_RISCV64_HYPERCALL_MMIO_SIZE {
		return _KVM_HYPERCALL_MAX
	}

	id := int((addr - riscv64HypercallMMIOBase) >> 2)
	printHex([]byte("RISC-V hypercall ID:"), uint64(id))
	return id
}

// bluepillStopGuest is responsible for injecting sError.
//
//go:nosplit
func bluepillStopGuest(c *vCPU) {
	interrupt := uint32(ring0.Bounce)
	// Interrupt: we must have requested an interrupt
	// window; set the interrupt line.
	if _, _, errno := unix.RawSyscall( // escapes: no
		unix.SYS_IOCTL,
		uintptr(c.fd),
		KVM_INTERRUPT,
		uintptr(unsafe.Pointer(&interrupt))); errno != 0 {
		throw("interrupt injection failed")
	}
	// Clear previous injection request.
	c.runData.requestInterruptWindow = 0
}

// bluepillSigBus is responsible for injecting sError to trigger sigbus.
//
//go:nosplit
func bluepillSigBus(c *vCPU) {
	interrupt := uint32(ring0.Sigbus)
	// Interrupt: we must have requested an interrupt
	// window; set the interrupt line.
	if _, _, errno := unix.RawSyscall( // escapes: no
		unix.SYS_IOCTL,
		uintptr(c.fd),
		KVM_INTERRUPT,
		uintptr(unsafe.Pointer(&interrupt))); errno != 0 {
		throw("interrupt injection failed")
	}
	// Clear previous injection request.
	c.runData.requestInterruptWindow = 0
}

// bluepillExtDabt is responsible for injecting external data abort.
//
//go:nosplit
func bluepillExtDabt(c *vCPU) {
	interrupt := uint32(ring0.ExtDabt)
	// Interrupt: we must have requested an interrupt
	// window; set the interrupt line.
	if _, _, errno := unix.RawSyscall( // escapes: no
		unix.SYS_IOCTL,
		uintptr(c.fd),
		KVM_INTERRUPT,
		uintptr(unsafe.Pointer(&interrupt))); errno != 0 {
		throw("interrupt injection failed")
	}
	// Clear previous injection request.
	c.runData.requestInterruptWindow = 0
}

// bluepillHandleEnosys is responsible for handling enosys error.
//
//go:nosplit
func bluepillHandleEnosys(c *vCPU) {
	bluepillExtDabt(c)
}

// bluepillReadyStopGuest checks whether the current vCPU is ready for sError injection.
//
//go:nosplit
func bluepillReadyStopGuest(c *vCPU) bool {
	return true
}

// bluepillArchHandleExit checks architecture specific exitcode.
//
// This handles RISC-V specific exit reasons including KVM_EXIT_RISCV_SBI
// for Supervisor Binary Interface calls from VS-Mode guests.
//
// Keep architecture-specific exit handling out of bluepillHandler's frame. The
// latter runs on a signal stack and must remain within Go's nosplit limit.
//
//go:noinline
//go:nosplit
func bluepillArchHandleExit(c *vCPU, context unsafe.Pointer) bool {
	switch c.runData.exitReason {
	case _KVM_EXIT_RISCV_SBI:
		extID := c.runData.data[0]
		funcID := c.runData.data[1]

		// ring0.Halt requested a return to the host Sentry.
		if extID == _SBI_EXT_GVISOR &&
			funcID == _SBI_GVISOR_VMEXIT {
			c.runData.data[8] = 0 // SBI error.
			c.runData.data[9] = 0 // SBI value.
			bluepillGuestExit(c, context)
			return false
		}

		// With the custom forwarding capability enabled, other VS ecalls
		// are Sentry Linux syscalls, not SBI extension requests. Restore the
		// actual guest context so sigreturn reexecutes the ecall on the host.
		captureRiscvSyscall(c)
		c.restartAfterSyscall = true
		bluepillGuestExit(c, context)
		return false

	default:
		c.die(bluepillArchContext(context), "unknown")
		return false
	}
}

// captureRiscvSyscall saves the supervisor register state at the ecall. The
// shared CPU buffer still contains the entry snapshot and may belong to a
// different goroutine after the Go scheduler runs in the guest.
//
//go:noinline
//go:nosplit
func captureRiscvSyscall(c *vCPU) {
	regs := c.CPU.Registers()
	for i := range regs.Regs {
		reg := kvmOneReg{
			id:   _KVM_RISCV64_REGS_PC + uint64(i),
			addr: uint64(uintptr(unsafe.Pointer(&regs.Regs[i]))),
		}
		if errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(c.fd), _KVM_GET_ONE_REG, uintptr(unsafe.Pointer(&reg))); errno != 0 {
			throw("get forwarded Linux syscall registers failed")
		}
	}
}

// restartRiscvGuest resumes through the supervisor entry trampoline on the
// next bluepill. Linux completes the pending SBI return by advancing PC by four
// bytes before entering, so program the trampoline PC minus one instruction.
//
//go:noinline
//go:nosplit
func restartRiscvGuest(c *vCPU, context *arch.SignalContext64) {
	value := uint64(ring0.AddrOfStart()) - 4
	reg := kvmOneReg{id: _KVM_RISCV64_REGS_PC, addr: uint64(uintptr(unsafe.Pointer(&value)))}
	if errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(c.fd), _KVM_SET_ONE_REG, uintptr(unsafe.Pointer(&reg))); errno != 0 {
		throw("reset guest entry PC failed")
	}
	value = context.Regs[4]
	reg.id = _KVM_RISCV64_REGS_TP
	if errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(c.fd), _KVM_SET_ONE_REG, uintptr(unsafe.Pointer(&reg))); errno != 0 {
		throw("reset guest entry TP failed")
	}
	value = uint64(uintptr(unsafe.Pointer(&c.CPU)) | ring0.KernelStartAddress)
	reg.id = _KVM_RISCV64_REGS_SSCRATCH
	if errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(c.fd), _KVM_SET_ONE_REG, uintptr(unsafe.Pointer(&reg))); errno != 0 {
		throw("reset guest sscratch failed")
	}
}

// captureMMIOExit prints the accepted KVM D-extension state at unexpected MMIO
// exit. Query one
// register per build: this function runs on the signal stack and must remain
// within the linker-enforced nosplit stack limit.
//
//go:nosplit
func captureMMIOExit(c *vCPU) {
	var value uint64
	reg := kvmOneReg{
		id:   _KVM_RISCV64_ISA_EXT_D,
		addr: uint64(uintptr(unsafe.Pointer(&value))),
	}
	errno := hostsyscall.RawSyscallErrno(
		unix.SYS_IOCTL,
		uintptr(c.fd),
		_KVM_GET_ONE_REG,
		uintptr(unsafe.Pointer(&reg)),
	)
	printHex([]byte("Unexpected MMIO guest D extension:"), value)
	printHex([]byte("Unexpected MMIO D extension errno:"), uint64(errno))
}
