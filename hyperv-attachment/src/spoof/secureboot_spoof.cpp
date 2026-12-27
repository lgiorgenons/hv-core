#include "secureboot_spoof.hpp"
#include "../arch/defs.hpp"
#include "../arch/current.hpp"
#include "../mem/map.hpp"
#include "../mem/mem.hpp"
#include "../mem/guest.hpp"
#include "../mem/alloc/page.hpp"
#include "../slat/hook/hook.hpp"
#include <boot_info.hpp>
#include <crt.hpp>
#include <intrin.h>
#include <string.h>

namespace
{
	// KUSER_SHARED_DATA — fixed kernel VA on all x64 Windows
	constexpr std::uintptr_t KUSER_SHARED_DATA_VA = 0xFFFFF78000000000ULL;

	// offset of DbgSecureBoot (UCHAR) inside KUSER_SHARED_DATA
	constexpr std::size_t SECUREBOOT_OFFSET = 0x0264;

	// SharedDataFlags offset — bit 8 is DbgSecureBootEnabled
	constexpr std::size_t SHARED_DATA_FLAGS_OFFSET = 0x02EC;
	constexpr std::uint32_t SECUREBOOT_FLAG_BIT = (1u << 8);

	volatile long g_hooked = 0;
}

void spoof::secureboot::init(const boot_info&) noexcept
{
	// nothing to do at boot — hook is lazy
}

bool spoof::secureboot::hook() noexcept
{
	// one-shot — only hook once
	if (_InterlockedCompareExchange(&g_hooked, 1, 0) != 0)
		return true;

	// resolve GPA of KUSER_SHARED_DATA via current guest CR3
	const auto guest_cr3 = arch::guest_cr3();
	const auto gpa = mem::guest::translate_va(guest_cr3, KUSER_SHARED_DATA_VA);
	if (!gpa)
	{
		_InterlockedExchange(&g_hooked, 0);
		return false;
	}

	const auto page_gpa = gpa & ~page_mask;

	// allocate shadow page
	void* shadow = mem::page::alloc();
	if (!shadow)
	{
		_InterlockedExchange(&g_hooked, 0);
		return false;
	}

	// copy original page content
	auto* src = mem::map_phys<const void*>(page_gpa);
	memcpy(shadow, src, page_size);

	// patch DbgSecureBoot byte to 1
	auto* shadow_bytes = static_cast<std::uint8_t*>(shadow);
	const std::size_t secureboot_off_in_page = SECUREBOOT_OFFSET + (gpa - page_gpa);
	shadow_bytes[secureboot_off_in_page] = 1;

	// set DbgSecureBootEnabled flag in SharedDataFlags
	const std::size_t flags_off_in_page = SHARED_DATA_FLAGS_OFFSET + (gpa - page_gpa);
	auto* flags_ptr = reinterpret_cast<std::uint32_t*>(shadow_bytes + flags_off_in_page);
	*flags_ptr |= SECUREBOOT_FLAG_BIT;

	// install SLAT hook — reads from this page return our shadow
	const phys_addr shadow_hpa = mem::phys_for_map(shadow);
	if (!slat::hook::add(page_gpa, shadow_hpa))
	{
		_InterlockedExchange(&g_hooked, 0);
		return false;
	}

	return true;
}
