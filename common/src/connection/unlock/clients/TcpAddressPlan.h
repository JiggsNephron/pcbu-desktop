#pragma once

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

namespace TcpAddressPlan {
// A successful TCP connection ends fallback, even if the user later denies the unlock.
template <typename Connect>
bool Try(const std::string &primary, const std::string &secondary, const std::string &last, uint32_t timeout, uint32_t retries, Connect connect) {
  std::vector<std::string> addresses;
  if(!primary.empty())
    addresses.push_back(primary);
  if(!secondary.empty() && secondary != primary)
    addresses.push_back(secondary);
  if(addresses.empty())
    return false;
  if(addresses.size() == 1) {
    for(uint32_t attempt = 0;; ++attempt) {
      if(connect(addresses.front(), timeout))
        return true;
      if(attempt == retries)
        return false;
    }
  }

  if(last == secondary)
    std::swap(addresses[0], addresses[1]);
  for(auto seconds : {uint32_t{1}, timeout})
    for(const auto &address : addresses)
      if(connect(address, seconds))
        return true;
  return false;
}
} // namespace TcpAddressPlan
