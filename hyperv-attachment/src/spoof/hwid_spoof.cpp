#include "hwid_spoof.hpp"
#include "../arch/defs.hpp"
#include "../arch/current.hpp"
#include "../mem/map.hpp"
#include "../mem/alloc/page.hpp"
#include "../slat/hook/hook.hpp"
#include <boot_info.hpp>
#include <guest_regs.hpp>
#include <crt.hpp>
#include <intrin.h>
#include <cstdint>
#include <string.h>

namespace
{
	spoof::hwid_config g_config{};

	// xorshift64 seeded from rdtsc — good enough for unique IDs per boot
	std::uint64_t rng_state = 0;

	std::uint64_t xorshift64()
	{
		std::uint64_t x = rng_state;
		x ^= x << 13;
		x ^= x >> 7;
		x ^= x << 17;
		rng_state = x;
		return x;
	}

	void fill_random_hex(char* buf, std::size_t len)
	{
		for (std::size_t i = 0; i < len; ++i)
		{
			auto v = static_cast<char>(xorshift64() & 0xF);
			buf[i] = v < 10 ? ('0' + v) : ('A' + v - 10);
		}
	}

	void fill_random_bytes(char* buf, std::size_t len)
	{
		for (std::size_t i = 0; i < len; ++i)
			buf[i] = static_cast<char>(xorshift64() & 0xFF);
	}

	// SMBIOS entry point signature "_SM_" at paragraph-aligned addresses in 0xF0000-0xFFFFF
	constexpr phys_addr smbios_scan_start = 0xF0000;
	constexpr phys_addr smbios_scan_end   = 0x100000;

	struct smbios_entry_point
	{
		char anchor[4];           // _SM_
		std::uint8_t checksum;
		std::uint8_t length;
		std::uint8_t major;
		std::uint8_t minor;
		std::uint16_t max_struct_size;
		std::uint8_t revision;
		std::uint8_t formatted[5];
		char intermediate_anchor[5]; // _DMI_
		std::uint8_t intermediate_checksum;
		std::uint16_t table_length;
		std::uint32_t table_address;
		std::uint16_t table_entry_count;
		std::uint8_t bcd_revision;
	};

	struct smbios_header
	{
		std::uint8_t type;
		std::uint8_t length;
		std::uint16_t handle;
	};

	// SMBIOS type 1 = System Information — contains serial, UUID, manufacturer, product
	constexpr std::uint8_t SMBIOS_TYPE_SYSTEM = 1;
	// SMBIOS type 2 = Baseboard — contains serial
	constexpr std::uint8_t SMBIOS_TYPE_BASEBOARD = 2;
	// SMBIOS type 3 = Chassis — contains serial
	constexpr std::uint8_t SMBIOS_TYPE_CHASSIS = 3;

	phys_addr g_smbios_table_phys = 0;
	std::uint16_t g_smbios_table_len = 0;
	void* g_shadow_smbios = nullptr;

	phys_addr find_smbios_entry() noexcept
	{
		for (phys_addr addr = smbios_scan_start; addr < smbios_scan_end; addr += 16)
		{
			auto* ptr = mem::map_phys<const char*>(addr);
			if (ptr[0] == '_' && ptr[1] == 'S' && ptr[2] == 'M' && ptr[3] == '_')
				return addr;
		}
		return 0;
	}

	// walk past the formatted area and string table of an SMBIOS struct
	const std::uint8_t* skip_smbios_strings(const std::uint8_t* data, std::uint8_t struct_len) noexcept
	{
		const std::uint8_t* p = data + struct_len;
		if (*p == 0) ++p; // no strings — single null then terminator
		while (*p != 0)
		{
			while (*p != 0) ++p;
			++p;
		}
		++p; // skip final null
		return p;
	}

	// returns pointer to the Nth string (1-based) in the string table after the struct
	char* find_smbios_string(std::uint8_t* data, std::uint8_t struct_len, std::uint8_t index) noexcept
	{
		if (index == 0) return nullptr;
		char* p = reinterpret_cast<char*>(data + struct_len);
		for (std::uint8_t i = 1; i < index; ++i)
		{
			while (*p != 0) ++p;
			++p;
			if (*p == 0) return nullptr; // ran past end
		}
		return p;
	}

	void overwrite_string_safe(char* target, const char* replacement, std::size_t max_len) noexcept
	{
		std::size_t orig_len = 0;
		while (target[orig_len] != 0 && orig_len < 128) ++orig_len;
		std::size_t copy_len = 0;
		while (replacement[copy_len] != 0 && copy_len < max_len) ++copy_len;
		// only overwrite up to original length to avoid shifting the table
		std::size_t write_len = copy_len < orig_len ? copy_len : orig_len;
		memcpy(target, replacement, write_len);
		// pad remainder with spaces
		for (std::size_t i = write_len; i < orig_len; ++i)
			target[i] = ' ';
	}

	void patch_smbios_table(std::uint8_t* table, std::uint16_t table_len) noexcept
	{
		std::uint8_t* p = table;
		std::uint8_t* end = table + table_len;

		while (p < end)
		{
			auto* hdr = reinterpret_cast<smbios_header*>(p);
			if (p + hdr->length > end) break;

			switch (hdr->type)
			{
			case SMBIOS_TYPE_SYSTEM: // Type 1: System Information
			{
				// offset 0x04 = manufacturer string index
				// offset 0x05 = product string index
				// offset 0x06 = version string index
				// offset 0x07 = serial number string index
				// offset 0x08 = UUID (16 bytes at offset 0x08)
				if (hdr->length >= 0x19)
				{
					// spoof UUID directly in the struct (16 bytes at offset 8)
					memcpy(p + 0x08, g_config.smbios_uuid, 16);

					// spoof serial string
					std::uint8_t serial_idx = p[0x07];
					char* serial_str = find_smbios_string(p, hdr->length, serial_idx);
					if (serial_str)
						overwrite_string_safe(serial_str, g_config.smbios_serial, sizeof(g_config.smbios_serial));

					// spoof manufacturer string
					std::uint8_t mfr_idx = p[0x04];
					char* mfr_str = find_smbios_string(p, hdr->length, mfr_idx);
					if (mfr_str)
						overwrite_string_safe(mfr_str, g_config.smbios_manufacturer, sizeof(g_config.smbios_manufacturer));

					// spoof product string
					std::uint8_t prod_idx = p[0x05];
					char* prod_str = find_smbios_string(p, hdr->length, prod_idx);
					if (prod_str)
						overwrite_string_safe(prod_str, g_config.smbios_product, sizeof(g_config.smbios_product));
				}
				break;
			}
			case SMBIOS_TYPE_BASEBOARD: // Type 2: Baseboard
			{
				// offset 0x07 = serial number string index
				if (hdr->length >= 0x09)
				{
					std::uint8_t serial_idx = p[0x07];
					char* serial_str = find_smbios_string(p, hdr->length, serial_idx);
					if (serial_str)
						overwrite_string_safe(serial_str, g_config.smbios_serial, sizeof(g_config.smbios_serial));
				}
				break;
			}
			case SMBIOS_TYPE_CHASSIS: // Type 3: Chassis
			{
				// offset 0x07 = serial number string index
				if (hdr->length >= 0x09)
				{
					std::uint8_t serial_idx = p[0x07];
					char* serial_str = find_smbios_string(p, hdr->length, serial_idx);
					if (serial_str)
						overwrite_string_safe(serial_str, g_config.smbios_serial, sizeof(g_config.smbios_serial));
				}
				break;
			}
			case 0x7F: // end-of-table
				return;
			default:
				break;
			}

			// advance past strings
			p = const_cast<std::uint8_t*>(skip_smbios_strings(p, hdr->length));
		}
	}

	// CPUID brand string — leaves 0x80000002..0x80000004, 48 bytes total
	// we build a generic-looking brand that doesn't leak real CPU model
	char g_fake_brand[48] = {};

	void build_fake_brand() noexcept
	{
		// XOR-masked brand template — no plaintext in binary
		constexpr char enc[] = {
			'I'^0x37,'n'^0x37,'t'^0x37,'e'^0x37,'l'^0x37,'('^0x37,'R'^0x37,')'^0x37,
			' '^0x37,'C'^0x37,'o'^0x37,'r'^0x37,'e'^0x37,'('^0x37,'T'^0x37,'M'^0x37,
			')'^0x37,' '^0x37,'P'^0x37,'r'^0x37,'o'^0x37,'c'^0x37,'e'^0x37,'s'^0x37,
			's'^0x37,'o'^0x37,'r'^0x37,' '^0x37,' '^0x37,'@'^0x37,' '^0x37,'3'^0x37,
			'.'^0x37,'0'^0x37,'0'^0x37,'G'^0x37,'H'^0x37,'z'^0x37,
		};
		for (int i = 0; i < 38; ++i)
			g_fake_brand[i] = enc[i] ^ 0x37;
		// pad to 48 with spaces
		for (std::size_t i = sizeof(base) - 1; i < 48; ++i)
			g_fake_brand[i] = ' ';
		// insert random 4-digit model
		g_fake_brand[30] = '0' + static_cast<char>(xorshift64() % 10);
		g_fake_brand[31] = '0' + static_cast<char>(xorshift64() % 10);
		g_fake_brand[32] = '0' + static_cast<char>(xorshift64() % 10);
		g_fake_brand[33] = '0' + static_cast<char>(xorshift64() % 10);
	}
}

void spoof::generate_random_ids() noexcept
{
	rng_state = __rdtsc();

	// generate random serial (hex string)
	fill_random_hex(g_config.smbios_serial, 16);
	g_config.smbios_serial[16] = 0;

	// generate random UUID
	fill_random_bytes(g_config.smbios_uuid, 16);

	// generate random manufacturer
	constexpr char mfr_enc[] = { 'O'^0x1A, 'E'^0x1A, 'M'^0x1A, '-'^0x1A };
	for (int i = 0; i < 4; ++i) g_config.smbios_manufacturer[i] = mfr_enc[i] ^ 0x1A;
	fill_random_hex(g_config.smbios_manufacturer + 4, 8);
	g_config.smbios_manufacturer[12] = 0;

	// generate random product name
	constexpr char prod_enc[] = { 'S'^0x1A, 'y'^0x1A, 's'^0x1A, 't'^0x1A, 'e'^0x1A, 'm'^0x1A, '-'^0x1A };
	for (int i = 0; i < 7; ++i) g_config.smbios_product[i] = prod_enc[i] ^ 0x1A;
	fill_random_hex(g_config.smbios_product + 7, 8);
	g_config.smbios_product[15] = 0;

	// generate random disk serial
	fill_random_hex(g_config.disk_serial, 16);
	g_config.disk_serial[16] = 0;

	// generate random MAC (keeping locally administered bit set, unicast)
	fill_random_bytes(g_config.mac_addr, 6);
	g_config.mac_addr[0] = static_cast<char>((g_config.mac_addr[0] & 0xFE) | 0x02); // locally administered, unicast

	build_fake_brand();

	g_config.initialized = true;
}

void spoof::init(const boot_info&) noexcept
{
	generate_random_ids();

	// locate SMBIOS entry point in physical memory
	const phys_addr entry_phys = find_smbios_entry();
	if (!entry_phys) return;

	auto* entry = mem::map_phys<const smbios_entry_point*>(entry_phys);
	g_smbios_table_phys = entry->table_address;
	g_smbios_table_len  = entry->table_length;
}

bool spoof::hook_smbios() noexcept
{
	if (!g_smbios_table_phys || !g_smbios_table_len)
		return false;

	// hook each page that the SMBIOS table spans
	const phys_addr table_start = g_smbios_table_phys & ~page_mask;
	const phys_addr table_end   = (g_smbios_table_phys + g_smbios_table_len + page_mask) & ~page_mask;
	const std::size_t page_count = static_cast<std::size_t>((table_end - table_start) >> page_shift);

	// allocate shadow pages and copy+patch
	for (std::size_t i = 0; i < page_count; ++i)
	{
		void* shadow = mem::page::alloc();
		if (!shadow) return false;

		const phys_addr src_phys = table_start + (i << page_shift);
		auto* src = mem::map_phys<const void*>(src_phys);
		memcpy(shadow, src, page_size);

		// patch the portion of SMBIOS that falls in this page
		const phys_addr page_phys = table_start + (i << page_shift);
		if (g_smbios_table_phys >= page_phys && g_smbios_table_phys < page_phys + page_size)
		{
			const std::size_t offset_in_page = static_cast<std::size_t>(g_smbios_table_phys - page_phys);
			auto* table_in_shadow = reinterpret_cast<std::uint8_t*>(shadow) + offset_in_page;
			std::uint16_t usable_len = g_smbios_table_len;
			if (offset_in_page + usable_len > page_size)
				usable_len = static_cast<std::uint16_t>(page_size - offset_in_page);
			patch_smbios_table(table_in_shadow, usable_len);
		}

		const phys_addr shadow_hpa = mem::phys_for_map(shadow);
		slat::hook::add(src_phys, shadow_hpa);
	}

	return true;
}

bool spoof::handle_cpuid_spoof(guest_regs& regs, std::uint64_t leaf) noexcept
{
	if (leaf < 0x80000002 || leaf > 0x80000004)
		return false;

	const std::size_t base = static_cast<std::size_t>((leaf - 0x80000002) * 16);
	const auto* brand = reinterpret_cast<const std::uint32_t*>(g_fake_brand + base);

	regs.rax = brand[0];
	regs.rbx = brand[1];
	regs.rcx = brand[2];
	regs.rdx = brand[3];
	return true;
}

const spoof::hwid_config& spoof::config() noexcept
{
	return g_config;
}
