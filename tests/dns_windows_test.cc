#include "../src/dns_windows.hpp"

#include <cassert>
#include <cstdint>
#include <vector>

int main() {
  using portdog_dns::Message;
  using Bytes = std::vector<std::uint8_t>;
  const Bytes query = {
      0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
      3, 'W', 'W', 'W', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
      0, 1, 0, 1};
  Message result;
  assert(portdog_dns::parse(query.data(), query.size(), result));
  assert(!result.response && result.id == 0x1234 && result.name == "www.example.com");

  Bytes response = query;
  response[2] = 0x81;
  response[3] = 0x80;
  response[7] = 2;
  // www.example.com CNAME example.com, TTL 30.
  response.insert(response.end(), {0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 30, 0, 2, 0xc0, 0x10});
  // example.com A 192.0.2.1, TTL 60.
  response.insert(response.end(), {0xc0, 0x10, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1});
  assert(portdog_dns::parse(response.data(), response.size(), result));
  assert(result.response && result.answers.size() == 1);
  assert(result.answers[0].ttl == 30 && result.answers[0].address == Bytes({192, 0, 2, 1}));
  for (std::size_t i = 0; i < response.size(); ++i)
    assert(!portdog_dns::parse(response.data(), i, result));

  Bytes loop = query;
  loop[12] = 0xc0;
  loop[13] = 0x0c;
  assert(!portdog_dns::parse(loop.data(), loop.size(), result));
  Bytes truncated = response;
  truncated[2] |= 0x02;
  assert(!portdog_dns::parse(truncated.data(), truncated.size(), result));
}
