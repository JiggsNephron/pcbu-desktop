// Windows only. Link LocalPinStorage.cpp and StringUtils.cpp without the app storage implementation.
// All writes target a new temporary directory. No real credentials or Windows sign-in attempts.
#include "storage/LocalPinStorage.h"
#include "storage/AppSettings.h"
#include "shell/Shell.h"
#include "utils/Utils.h"
#include <chrono>
#include <fstream>

namespace fs = std::filesystem;
static fs::path fixture;
static int64_t now = 100000;
int64_t Utils::GetCurrentTimeMs() { return now; }
fs::path AppSettings::GetBaseDir() { return fixture; }
bool Shell::Remove(const fs::path &path, bool) { return fs::remove(path); }

int main() {
  using Store = LocalPinStorage;
  using Result = LocalPinResult;
  fixture = fs::temp_directory_path() / ("PulseUnlock-test-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  if(!fs::create_directory(fixture))
    return 1;
  const std::string user = "TEST\\fixture";
  if(Store::Save(user, "2345", "dummy") || Store::Save(user, "abcde", "dummy"))
    return 2;
  if(!Store::Save(user, "01234", "dummy") || !Store::IsEnabledForUser("test\\FIXTURE"))
    return 3;
  if(Store::TryUnlock("TEST\\other", "01234").result != Result::NOT_ENABLED)
    return 4;
  for(int n = 1; n <= 4; ++n) {
    auto result = Store::TryUnlock(user, "00000");
    if(result.result != Result::INVALID_PIN || result.failedAttempts != n || !result.password.empty())
      return 5;
  }
  if(Store::TryUnlock(user, "00000").result != Result::LOCKED)
    return 6;
  now += 59999;
  if(Store::TryUnlock(user, "01234").result != Result::LOCKED)
    return 7;
  ++now;
  auto result = Store::TryUnlock(user, "01234");
  if(result.result != Result::SUCCESS || result.password != "dummy")
    return 8;
  if(Store::TryUnlock(user, "00000").failedAttempts != 1)
    return 9;
  if(!Store::Clear() || Store::IsEnabledForUser(user))
    return 10;
  std::ofstream(fixture / "local_pin.json") << "{}";
  if(Store::TryUnlock(user, "01234").result != Result::STORAGE_ERROR)
    return 11;
  return Store::Clear() && fs::remove(fixture) ? 0 : 12;
}
