#ifndef PCBU_DESKTOP_LOCALPINSTORAGE_H
#define PCBU_DESKTOP_LOCALPINSTORAGE_H

#include <optional>
#include <string>

enum class LocalPinResult { SUCCESS, NOT_ENABLED, INVALID_PIN, LOCKED, STORAGE_ERROR };

struct LocalPinUnlockResult {
  LocalPinResult result{LocalPinResult::STORAGE_ERROR};
  std::string password{};
  int failedAttempts{};
  int lockSecondsRemaining{};
};

class LocalPinStorage {
public:
  static constexpr int PIN_LENGTH = 5;

  static bool IsEnabledForUser(const std::string &userName);
  static std::optional<std::string> GetConfiguredUserName();
  static bool Save(const std::string &userName, const std::string &pin, const std::string &password);
  static bool Clear();
  static LocalPinUnlockResult TryUnlock(const std::string &userName, const std::string &pin);

private:
  LocalPinStorage() = default;
};

#endif // PCBU_DESKTOP_LOCALPINSTORAGE_H
