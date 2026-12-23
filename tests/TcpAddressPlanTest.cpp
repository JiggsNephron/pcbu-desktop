// Standalone C++20 test. No network or paired device required.
#include "../common/src/connection/unlock/clients/TcpAddressPlan.h"

#include <cassert>
#include <utility>

using Attempt = std::pair<std::string, uint32_t>;

static void Check(const std::string &primary, const std::string &secondary, const std::string &last,
                  const std::vector<Attempt> &expected, size_t successAt = 0) {
  std::vector<Attempt> attempts;
  bool connected = TcpAddressPlan::Try(primary, secondary, last, 5, 2, [&](const std::string &ip, uint32_t timeout) {
    attempts.emplace_back(ip, timeout);
    return attempts.size() == successAt;
  });
  assert(attempts == expected);
  assert(connected == (successAt != 0));
}

int main() {
  const std::string a = "192.0.2.1", b = "192.0.2.2";
  Check("", "", a, {});
  Check(a, "", "", {{a, 5}, {a, 5}, {a, 5}});
  Check(a, a, a, {{a, 5}}, 1);
  Check(a, b, "", {{a, 1}, {b, 1}, {a, 5}, {b, 5}});
  Check(a, b, b, {{b, 1}}, 1);
  Check(a, b, b, {{b, 1}, {a, 1}}, 2);
  Check(a, b, "192.0.2.3", {{a, 1}, {b, 1}, {a, 5}}, 3);
}
