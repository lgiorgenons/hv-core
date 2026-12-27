#include "secureboot_spoof.hpp"
#include "../arch/defs.hpp"
#include "../arch/current.hpp"
#include "../mem/map.hpp"
#include "../mem/mem.hpp"
#include "../mem/guest.hpp"
#include "../mem/alloc/page.hpp"
#include "../slat/cr3/cr3.hpp"
#include "../slat/cr3/split.hpp"
#include "../slat/hook/cache.hpp"
#include <boot_info.hpp>
#include <crt.hpp>
#include <intrin.h>
#include <string.h>

namespace
{
	// KUSER_SHARED_DATA — fixed kernel VA on all x64 Windows
	constexpr std::uintptr_t KUSER_SHARED_DATA_VA = 0xFFFFF78000000000ULL;

	// SharedDataFlags offset — bit 7 is DbgSecureBootEnabled
	constexpr std::size_t SHARED_DATA_FLAGS_OFFSET = 0x02F0;
	constexpr std::uint32_t SECUREBOOT_FLAG_BIT = (1u << 7);

	volatile long g_hooked = 0;
}

void spoof::secureboot::init(const boot_info&) noexcept
{
}

bool spoof::secureboot::hook() noexcept
{
	if (_InterlockedCompareExchange(&g_hooked, 1, 0) != 0)
		return true;

	const auto guest_cr3 = arch::guest_cr3();
	const auto gpa = mem::guest::translate_va(guest_cr3, KUSER_SHARED_DATA_VA);
	if (!gpa)
	{
		_InterlockedExchange(&g_hooked, 0);
		return false;
	}

	const auto page_gpa = gpa & ~page_mask;

	void* shadow = mem::page::alloc();
	if (!shadow)
	{
		_InterlockedExchange(&g_hooked, 0);
		return false;
	}

	auto* src = mem::map_phys<const void*>(page_gpa);
	memcpy(shadow, src, page_size);

	auto* shadow_bytes = static_cast<std::uint8_t*>(shadow);
	auto* flags_ptr = reinterpret_cast<std::uint32_t*>(shadow_bytes + SHARED_DATA_FLAGS_OFFSET);
	*flags_ptr |= SECUREBOOT_FLAG_BIT;

	const phys_addr shadow_hpa = mem::phys_for_map(shadow);

	// rewrite PTE in both SLAT cr3s to point at shadow with full rwx
	// this makes ALL accesses (read/write/exec) see the patched page
	auto* pte_hv = slat::cr3::find_split_leaf(slat::cr3::hyperv, page_gpa);
	if (!pte_hv)
	{
		_InterlockedExchange(&g_hooked, 0);
		return false;
	}

	pte_hv->page_frame_number = shadow_hpa >> page_shift;
	arch::slat_set_perm(*pte_hv, page_perm::rwx);

	// shadow cr3 too if it exists
	if (slat::cr3::shadow.flags)
	{
		auto* pte_sh = slat::cr3::find_split_leaf(slat::cr3::shadow, page_gpa);
		if (pte_sh)
		{
			pte_sh->page_frame_number = shadow_hpa >> page_shift;
			arch::slat_set_perm(*pte_sh, page_perm::rwx);
		}
	}

	slat::cache::flush_all();

	return true;
}
