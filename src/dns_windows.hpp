#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace portdog_dns {

struct Answer {
  std::vector<std::uint8_t> address;
  std::uint32_t ttl;
};

struct Message {
  std::uint16_t id = 0;
  std::uint16_t type = 0;
  bool response = false;
  std::string name;
  std::vector<Answer> answers;
};

inline std::uint16_t word(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((p[0] << 8) | p[1]);
}

inline std::uint32_t dword(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(word(p)) << 16) | word(p + 2);
}

inline bool name(const std::uint8_t* data, std::size_t size, std::size_t& offset,
                 std::string& result) {
  std::size_t cursor = offset;
  bool jumped = false;
  result.clear();
  for (unsigned steps = 0; steps < 128 && cursor < size; ++steps) {
    const auto length = data[cursor++];
    if (length == 0) {
      if (!jumped) offset = cursor;
      return !result.empty();
    }
    if ((length & 0xc0) == 0xc0) {
      if (cursor >= size) return false;
      const auto target = static_cast<std::size_t>(((length & 0x3f) << 8) | data[cursor++]);
      if (!jumped) offset = cursor;
      jumped = true;
      cursor = target;
      continue;
    }
    if (length > 63 || cursor + length > size ||
        result.size() + length + (result.empty() ? 0 : 1) > 253) return false;
    if (!result.empty()) result += '.';
    for (unsigned i = 0; i < length; ++i) {
      auto c = data[cursor++];
      if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
      if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
        return false;
      result += static_cast<char>(c);
    }
  }
  return false;
}

inline bool parse(const std::uint8_t* data, std::size_t size, Message& out) {
  if (size < 12) return false;
  const auto flags = word(data + 2);
  if ((flags & 0x7a0f) != 0 || word(data + 4) != 1) return false;
  const auto count = word(data + 6);
  if (count > 128) return false;
  out = Message{};
  out.id = word(data);
  out.response = (flags & 0x8000) != 0;
  std::size_t offset = 12;
  if (!name(data, size, offset, out.name) || offset + 4 > size) return false;
  out.type = word(data + offset);
  if ((out.type != 1 && out.type != 28) || word(data + offset + 2) != 1) return false;
  offset += 4;
  if (!out.response) return count == 0;

  struct Record {
    std::string owner;
    std::string alias;
    std::uint32_t ttl;
    std::vector<std::uint8_t> address;
    std::uint16_t type;
  };
  std::vector<Record> records;
  for (unsigned i = 0; i < count; ++i) {
    Record record{};
    if (!name(data, size, offset, record.owner) || offset + 10 > size) return false;
    record.type = word(data + offset);
    const auto klass = word(data + offset + 2);
    record.ttl = dword(data + offset + 4);
    const auto length = word(data + offset + 8);
    offset += 10;
    if (offset + length > size) return false;
    if (klass == 1) {
      if (record.type == 5) {
        auto alias_offset = offset;
        if (!name(data, size, alias_offset, record.alias) || alias_offset != offset + length)
          return false;
      } else if ((record.type == 1 && length == 4) || (record.type == 28 && length == 16)) {
        record.address.assign(data + offset, data + offset + length);
      }
      records.push_back(std::move(record));
    }
    offset += length;
  }
  std::string owner = out.name;
  std::uint32_t ttl = UINT32_MAX;
  for (unsigned depth = 0; depth < 16; ++depth) {
    std::string next;
    for (const auto& record : records) {
      if (record.owner != owner) continue;
      if (record.type == out.type && !record.address.empty())
        out.answers.push_back({record.address, (std::min)(ttl, record.ttl)});
      if (record.type == 5 && !record.alias.empty()) {
        if (!next.empty() && next != record.alias) return false;
        next = record.alias;
        ttl = (std::min)(ttl, record.ttl);
      }
    }
    if (!out.answers.empty()) return true;
    if (next.empty() || next == owner) return true;
    owner = next;
  }
  return false;
}

}  // namespace portdog_dns
