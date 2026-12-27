#include "vmexit.hpp"
#include "hypercall/hypercall.hpp"
#include "first/first.hpp"
#include "../vcpu/vcpu.hpp"
#include "../arch/current.hpp"
#include "../slat/violation/violation.hpp"
#include "../intr/nmi.hpp"
#include "../spoof/hwid_spoof.hpp"
#include "../spoof/secureboot_spoof.hpp"
#include <boot_info.hpp>
#include <hypercall.hpp>
#include <crt.hpp>
#include <intrin.h>

using handler_fn = std::uint64_t(*)(std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t);

namespace
{
	handler_fn orig_handler = nullptr;

	// single-read flag — discovery leaf responds exactly once (atomic for multi-vCPU safety)
	volatile long key_consumed = 0;

	// ---- TSC adaptive compensation --------------------------------------
	// anti-cheats measure VM-exit overhead via rdtsc-cpuid-rdtsc.
	// naive subtraction drifts forever. instead:
	//   - EMA smooths per-exit cost so spikes don't cause visible jitter
	//   - hard cap prevents runaway drift vs hardware timers (HPET, APIC)
	//   - total drift limit halts compensation when cumulative offset is too large

	inline constexpr std::int64_t TSC_EXIT_CAP       = 5000;   // max cycles to hide per exit
	inline constexpr std::int64_t TSC_TOTAL_DRIFT_MAX = 50'000'000; // ~15ms at 3.4GHz — beyond this, stop compensating
	inline constexpr std::int64_t EMA_SHIFT           = 3;      // EMA weight = 1/8 new, 7/8 old


#if defined(ARCH_INTEL)
	inline constexpr std::uint64_t VMCS_TSC_OFFSET_FULL = 0x2010;

	std::int64_t read_tsc_offset()
	{
		std::uint64_t val = 0;
		__vmx_vmread(VMCS_TSC_OFFSET_FULL, &val);
		return static_cast<std::int64_t>(val);
	}

	void write_tsc_offset(std::int64_t val)
	{
		__vmx_vmwrite(VMCS_TSC_OFFSET_FULL, static_cast<std::uint64_t>(val));
	}
#elif defined(ARCH_AMD)
	inline constexpr std::size_t VMCB_TSC_OFFSET_OFF = 0x50;

	std::int64_t read_tsc_offset()
	{
		auto* cb = amd::vmcb();
		return *reinterpret_cast<std::int64_t*>(
			reinterpret_cast<std::uint8_t*>(&cb->control) + VMCB_TSC_OFFSET_OFF);
	}

	void write_tsc_offset(std::int64_t val)
	{
		auto* cb = amd::vmcb();
		*reinterpret_cast<std::int64_t*>(
			reinterpret_cast<std::uint8_t*>(&cb->control) + VMCB_TSC_OFFSET_OFF) = val;
	}
#endif

	void compensate_tsc(std::int64_t raw_cost)
	{
		if (raw_cost <= 0) return;

		auto& cpu = vcpu::curr();

		// update EMA: new = old + (sample - old) >> shift
		cpu.tsc_ema_exit_cost += (raw_cost - cpu.tsc_ema_exit_cost) >> EMA_SHIFT;

		// clamp to per-exit cap
		std::int64_t adj = cpu.tsc_ema_exit_cost;
		if (adj > TSC_EXIT_CAP) adj = TSC_EXIT_CAP;

		// check total drift limit
		if (cpu.tsc_total_drift + adj > TSC_TOTAL_DRIFT_MAX) return;

		cpu.tsc_total_drift += adj;
		write_tsc_offset(read_tsc_offset() - adj);
	}

	// ---- CPUID leaf hiding -----------------------------------------------
	// clears hypervisor-present bit and zeroes the hypervisor vendor range
	// so static checks (EAC, BE) see a clean CPU.
	void mask_cpuid_leaves(guest_regs& regs, std::uint64_t requested_leaf)
	{
		if (requested_leaf == 0x1)
		{
			regs.rcx &= ~(1ull << 31);
		}

		if (requested_leaf >= 0x40000000 && requested_leaf <= 0x400000FF)
		{
			regs.rax = 0;
			regs.rbx = 0;
			regs.rcx = 0;
			regs.rdx = 0;
		}
	}

	// MSRs that reveal VMX is active — return safe values instead of real ones
	bool handle_rdmsr(guest_regs& regs, std::uint64_t a1, std::uint64_t a2) noexcept
	{
		regs = arch::guest_regs(a1, a2);
		const std::uint32_t msr_id = static_cast<std::uint32_t>(regs.rcx);

		switch (msr_id)
		{
		case 0x3A:   // IA32_FEATURE_CONTROL — bit 2 = VMX outside SMX
			regs.rax = 0x1;  // lock bit set, VMX bits cleared
			regs.rdx = 0;
			return true;

		case 0x480:  // IA32_VMX_BASIC
		case 0x481:  // IA32_VMX_PINBASED_CTLS
		case 0x482:  // IA32_VMX_PROCBASED_CTLS
		case 0x483:  // IA32_VMX_EXIT_CTLS
		case 0x484:  // IA32_VMX_ENTRY_CTLS
		case 0x485:  // IA32_VMX_MISC
		case 0x486:  // IA32_VMX_CR0_FIXED0
		case 0x487:  // IA32_VMX_CR0_FIXED1
		case 0x488:  // IA32_VMX_CR4_FIXED0
		case 0x489:  // IA32_VMX_CR4_FIXED1
		case 0x48A:  // IA32_VMX_VMCS_ENUM
		case 0x48B:  // IA32_VMX_PROCBASED_CTLS2
		case 0x48C:  // IA32_VMX_EPT_VPID_CAP
		case 0x48D:  // IA32_VMX_TRUE_PINBASED_CTLS
		case 0x48E:  // IA32_VMX_TRUE_PROCBASED_CTLS
		case 0x48F:  // IA32_VMX_TRUE_EXIT_CTLS
		case 0x490:  // IA32_VMX_TRUE_ENTRY_CTLS
		case 0x491:  // IA32_VMX_VMFUNC
			regs.rax = 0;
			regs.rdx = 0;
			return true;

		default:
			return false;
		}
	}

	bool handle_vmexit(guest_regs& regs, std::uint64_t requested_leaf,
	                   std::uint64_t a1, std::uint64_t a2) noexcept
	{
		switch (arch::exit_reason())
		{
		case exit_reason::cpuid:
		{
			// discovery leaf — returns dynamic key once then self-destructs
			if (static_cast<std::uint32_t>(requested_leaf) == hc::discovery_leaf)
			{
				regs = arch::guest_regs(a1, a2);
				const std::uint32_t subleaf = static_cast<std::uint32_t>(regs.rcx);
				if (subleaf == hc::discovery_subleaf && hc::allowed_key != 0
				&& _InterlockedCompareExchange(&key_consumed, 1, 0) == 0)
				{
					regs.rax = static_cast<std::uint64_t>(hc::allowed_key & 0xFFFFFFFF);
					regs.rdx = static_cast<std::uint64_t>((hc::allowed_key >> 32) & 0xFFFF);
					regs.rbx = 0x48565243; // "HVRC" magic confirmation
					regs.rcx = 0;
				}
				else
				{
					regs.rax = 0;
					regs.rbx = 0;
					regs.rcx = 0;
					regs.rdx = 0;
				}
				return true;
			}

			const bool handled = hc::handle(regs);
			if (!handled)
			{
				regs = arch::guest_regs(a1, a2);
				if (!spoof::handle_cpuid_spoof(regs, requested_leaf))
					mask_cpuid_leaves(regs, requested_leaf);
				return true;
			}
			return handled;
		}
		case exit_reason::rdmsr:
			return handle_rdmsr(regs, a1, a2);
		case exit_reason::slat_violation:
			return slat::violation::handle();
		case exit_reason::nmi:
			intr::nmi::process();
			break;
		default:
			break;
		}

		return false;
	}
}

void vmexit::init(const boot_info& bi)
{
	orig_handler = reinterpret_cast<handler_fn>(bi.orig_vmexit_handler);

	// generate dynamic hypercall key — 48 bits from rdtsc xorshift
	std::uint64_t seed = __rdtsc();
	seed ^= seed << 13;
	seed ^= seed >> 7;
	seed ^= seed << 17;
	hc::allowed_key = seed & 0xFFFFFFFFFFFF; // 48-bit key

	spoof::init(bi);
	spoof::hook_smbios();
	spoof::secureboot::init(bi);
}

std::uint64_t vmexit::detour(const std::uint64_t a1, const std::uint64_t a2,
                              const std::uint64_t a3, const std::uint64_t a4)
{
	const std::uint64_t entry_tsc = __rdtsc();

	first::handle();
	first::handle_non_bsp();

	guest_regs regs = arch::guest_regs(a1, a2);
	const std::uint64_t requested_leaf = regs.rax;

	const auto ret = orig_handler(a1, a2, a3, a4);

	if (handle_vmexit(regs, requested_leaf, a1, a2))
		arch::set_guest_regs(a1, a2, regs);

	// adaptive TSC compensation
	const std::uint64_t exit_tsc = __rdtsc();
	compensate_tsc(static_cast<std::int64_t>(exit_tsc - entry_tsc));

	return ret;
}
