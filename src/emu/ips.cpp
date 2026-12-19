// license:BSD-3-Clause
// copyright-holders:eziochiu

#include "emu.h"
#include "ips.h"

#include <rapidjson/document.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string_view>

namespace ips {
namespace {

namespace fs = std::filesystem;
using namespace std::literals;

fs::path utf8_path(std::string_view name)
{
	return fs::path(std::u8string_view(reinterpret_cast<char8_t const *>(name.data()), name.size()));
}

bool filename(std::string_view name)
{
	return !name.empty() && name != "." && name != ".."
		&& name.find_first_of("/\\:\0\r\n"sv) == name.npos;
}

std::string_view trim(std::string_view s)
{
	auto const first = s.find_first_not_of(" \t\r\n");
	return first == s.npos ? std::string_view() : s.substr(first, s.find_last_not_of(" \t\r\n") - first + 1);
}

std::string_view field(std::string_view s)
{
	s = trim(s);
	if (s.size() >= 2 && (s.front() == '"' || s.front() == '\'') && s.front() == s.back())
		s = trim(s.substr(1, s.size() - 2));
	return s;
}

bool equal_ascii(std::string_view a, std::string_view b)
{
	return std::equal(a.begin(), a.end(), b.begin(), b.end(),
		[] (char x, char y) { return (x >= 'A' && x <= 'Z' ? x + 32 : x) == y; });
}

// An inaccessible directory, permission error or short read must not erase selections.
bool read_file(fs::path const &path, std::string &data, bool &io_error)
{
	std::error_code ec;
	auto const size = fs::file_size(path, ec);
	if (ec)
	{
		if (ec != std::errc::no_such_file_or_directory)
			io_error = true;
		return false;
	}
	std::ifstream f(path, std::ios::binary);
	if (f && size <= data.max_size())
	{
		data.resize(size);
		if (f.read(data.data(), data.size()) && f.peek() == std::char_traits<char>::eof() && !f.bad())
			return true;
	}
	io_error = true;
	return false;
}

bool read_ips(std::string_view input, uint32_t size, chunks &out)
{
	if (!input.starts_with("PATCH"))
		return false;
	input.remove_prefix(5);
	auto take = [&input] (unsigned count)
	{
		uint32_t value = 0;
		while (count--)
		{
			value = (value << 8) | uint8_t(input.front());
			input.remove_prefix(1);
		}
		return value;
	};
	auto const before = out.size();
	while (!input.starts_with("EOF"))
	{
		if (input.size() < 5)
			return false;
		uint32_t const offset = take(3);
		uint32_t const bytes = take(2);
		if (!bytes && input.size() < 3)
			return false;
		uint32_t const length = bytes ? bytes : take(2);
		uint32_t const stored = bytes ? bytes : 1;
		if (!length || offset >= size || length > size - offset || input.size() < stored)
			return false;
		out.push_back({ offset, length, std::vector<uint8_t>(input.begin(), input.begin() + stored) });
		input.remove_prefix(stored);
	}
	return input.size() == 3 && out.size() != before;
}

bool parse_dat(fs::path const &dir, std::string const &id, targets const &sizes, patches &pending, bool &io_error)
{
	std::string data;
	if (!filename(id) || !read_file(dir / utf8_path(id + ".dat"), data, io_error))
		return false;
	if (data.starts_with("\xef\xbb\xbf"))
		data.erase(0, 3);
	for (size_t i = 0; i < data.size(); ++i)
		if (data[i] == '\r')
			data[i] = (i + 1 < data.size() && data[i + 1] == '\n') ? ' ' : '\n';

	std::istringstream dat(std::move(data));
	std::string line;
	unsigned number = 0;
	while (std::getline(dat, line))
	{
		++number;
		auto const text = trim(line);
		if (text.starts_with("["))
			break;
		if ((text.empty() && line.find('\t') == line.npos) || text.starts_with("#") || text.starts_with(";"))
			continue;
		auto fail = [&] (char const *why)
		{
			osd_printf_info("IPS: %s.dat line %u: %s\n", id.c_str(), number, why);
			return false;
		};
		std::string_view const row(line);
		auto const a = row.find('\t');
		auto const b = a == row.npos ? row.npos : row.find('\t', a + 1);
		if (b == row.npos || row.find('\t', b + 1) != row.npos || field(row.substr(0, a)).empty())
			return fail("expected three tab-separated fields");
		std::string name(field(row.substr(a + 1, b - a - 1)));
		auto const token = field(row.substr(b + 1));
		if (!filename(name) || token.size() != 13 || !equal_ascii(token.substr(0, 4), "crc(") || token.back() != ')')
			return fail("invalid IPS name or CRC field");
		uint32_t crc;
		auto const end = token.data() + 12;
		auto const result = std::from_chars(token.data() + 4, end, crc, 16);
		if (result.ec != std::errc() || result.ptr != end)
			return fail("invalid CRC digits");
		auto const match = sizes.find(crc);
		if (match == sizes.end())
			return fail("CRC not found in active driver ROMs");
		if (name.size() < 4 || !equal_ascii(std::string_view(name).substr(name.size() - 4), ".ips"))
			name += ".ips";
		std::string binary;
		if (!read_file(dir / utf8_path(name), binary, io_error))
			return fail("cannot read IPS file");
		if (!read_ips(binary, match->second, pending[crc]))
			return fail("invalid, empty or out-of-range IPS data");
	}
	return !pending.empty() && !dat.bad();
}

// Only compare different DATs. Preserve the order of writes within one DAT.
bool conflicts(patches const &accepted, patches const &pending)
{
	for (auto const &[crc, records] : pending)
	{
		auto const found = accepted.find(crc);
		if (found == accepted.end())
			continue;
		std::map<uint32_t, uint32_t> ranges;
		for (auto const &r : found->second)
			ranges[r.offset] = std::max(ranges[r.offset], r.offset + r.length);
		uint32_t high = 0;
		for (auto &r : ranges)
			r.second = high = std::max(high, r.second);
		for (auto const &r : records)
		{
			auto const it = ranges.lower_bound(r.offset + r.length);
			if (it != ranges.begin() && std::prev(it)->second > r.offset)
				return true;
		}
	}
	return false;
}

bool save_config(fs::path const &path, std::string const &original, rapidjson::Document const &doc)
{
	rapidjson::StringBuffer buffer;
	rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
	if (!doc.Accept(writer))
		return false;
	auto tmp = path;
	tmp += ".tmp." + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
	std::ofstream f(tmp, std::ios::binary);
	if (!f)
		return false;
	f.write(buffer.GetString(), buffer.GetSize());
	f.close();
	std::error_code ec;
	std::string current;
	bool io_error = false;
	if (f && read_file(path, current, io_error) && current == original)
	{
		fs::rename(tmp, path, ec);
		if (!ec)
			return true;
	}
	fs::remove(tmp, ec);
	return false;
}

} // anonymous namespace

patches load(std::string const &game, targets const &sizes, std::string_view root)
{
	patches accepted;
	auto const path = fs::path("patch") / utf8_path(game + ".json");
	auto const dir = utf8_path(root.empty() ? "ips"sv : root) / utf8_path(game);
	std::string source;
	bool io_error = false;
	if (!read_file(path, source, io_error))
		return accepted;
	rapidjson::Document doc;
	auto json = std::string_view(source);
	if (json.starts_with("\xef\xbb\xbf"))
		json.remove_prefix(3);
	if (json.find('\0') != json.npos || doc.Parse<rapidjson::kParseValidateEncodingFlag>(json.data(), json.size()).HasParseError()
		|| !doc.IsObject() || !doc.HasMember("patches") || !doc["patches"].IsArray())
	{
		osd_printf_info("IPS: invalid configuration for %s, leaving unchanged\n", game.c_str());
		return accepted;
	}
	auto &list = doc["patches"];
	for (auto const &v : list.GetArray())
		if (!v.IsString())
			return accepted;
	if (list.Empty())
		return accepted;

	std::error_code ec;
	if (!fs::is_directory(dir, ec))
	{
		osd_printf_info("IPS: patch directory unavailable for %s, leaving configuration unchanged\n", game.c_str());
		return accepted;
	}
	std::set<std::string> seen;
	rapidjson::Value keep(rapidjson::kArrayType);
	for (auto const &v : list.GetArray())
	{
		std::string const id(v.GetString(), v.GetStringLength());
		patches pending;
		if (!seen.insert(id).second || !parse_dat(dir, id, sizes, pending, io_error) || conflicts(accepted, pending))
		{
			osd_printf_info("IPS: skipping duplicate, invalid or conflicting patch %s\n", id.c_str());
			continue;
		}
		for (auto &[crc, records] : pending)
		{
			auto &dest = accepted[crc];
			dest.insert(dest.end(), std::make_move_iterator(records.begin()), std::make_move_iterator(records.end()));
		}
		keep.PushBack(rapidjson::Value(v, doc.GetAllocator()), doc.GetAllocator());
		osd_printf_verbose("IPS: accepted %s\n", id.c_str());
	}
	if (!io_error && keep.Size() != list.Size())
	{
		list.Swap(keep);
		if (!save_config(path, source, doc))
			osd_printf_info("IPS: could not safely update %s.json\n", game.c_str());
	}
	return accepted;
}

void apply_patch(chunks const &records, uint64_t position, uint8_t *buffer, uint32_t length)
{
	for (auto const &r : records)
	{
		uint64_t const first = std::max<uint64_t>(position, r.offset);
		uint64_t const last = std::min<uint64_t>(position + length, uint64_t(r.offset) + r.length);
		if (first >= last)
			continue;
		auto *dest = buffer + (first - position);
		if (r.data.size() == 1)
			std::memset(dest, r.data.front(), last - first);
		else
			std::memcpy(dest, r.data.data() + (first - r.offset), last - first);
	}
}

} // namespace ips
