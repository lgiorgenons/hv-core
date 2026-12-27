#pragma once
#include <cstdint>

struct boot_info;

namespace spoof::secureboot
{
	void init(const boot_info& bi) noexcept;

	bool hook() noexcept;
}
