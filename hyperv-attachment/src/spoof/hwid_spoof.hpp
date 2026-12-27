#pragma once
#include <cstdint>

struct boot_info;
struct guest_regs;

namespace spoof
{
	struct hwid_config
	{
		char smbios_serial[32];
		char smbios_uuid[16];
		char smbios_manufacturer[32];
		char smbios_product[32];
		char disk_serial[20];
		char mac_addr[6];
		bool initialized;
	};

	void init(const boot_info& bi) noexcept;

	void generate_random_ids() noexcept;

	// called from vmexit cpuid handler for processor brand string
	bool handle_cpuid_spoof(guest_regs& regs, std::uint64_t leaf) noexcept;

	// SMBIOS shadow page hookup
	bool hook_smbios() noexcept;

	const hwid_config& config() noexcept;
}
