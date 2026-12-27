#pragma once
#include <cstdint>

namespace hc
{
	// discovery CPUID leaf — the cheat calls this once to retrieve the boot key
	inline constexpr std::uint32_t discovery_leaf    = 0x4F4E5855;
	inline constexpr std::uint32_t discovery_subleaf = 0xDE7EC7;

	// hypervisor side: set by vmexit::init at boot
	// cheat side: set by hc::discover_key() via CPUID discovery leaf (separate binary, separate copy)
	inline std::uint64_t allowed_key = 0;

	enum class type : std::uint64_t
	{
		test,
		curr_cr3,
		phys_mem_op,
		virt_mem_op,
		translate_va,
		hook_add,
		hook_remove,
		hide_page,
		rem_heap_size,
		add_log,
		flush_logs
	};

	union info
	{
		std::uint64_t val;

		struct
		{
			type type : 16;
			std::uint64_t key : 48;
		};
	};

	struct params
	{
		info info;
		std::uint64_t args[5];
	};
}
