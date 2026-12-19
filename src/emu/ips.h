// license:BSD-3-Clause
// copyright-holders:eziochiu
#ifndef MAME_EMU_IPS_H
#define MAME_EMU_IPS_H
#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace ips {

inline constexpr char OPTION_IPSPATH[] = "ipspath";

// Buffers use file offsets, before interleaving, byte swapping or decryption.
struct chunk
{
	uint32_t offset;
	uint32_t length;
	std::vector<uint8_t> data; // one byte for a repeated fill
};

using chunks = std::vector<chunk>;
using targets = std::map<uint32_t, uint32_t>; // driver CRC -> expected file length
using patches = std::map<uint32_t, chunks>;

patches load(std::string const &game, targets const &sizes, std::string_view root);
void apply_patch(chunks const &records, uint64_t position, uint8_t *buffer, uint32_t length);

} // namespace ips
#endif
