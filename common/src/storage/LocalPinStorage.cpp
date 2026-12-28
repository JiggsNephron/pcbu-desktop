#include "LocalPinStorage.h"

#include <algorithm>
#include <filesystem>
#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include "AppSettings.h"
#include "PairedDevicesStorage.h"
#include "shell/Shell.h"
#include "utils/StringUtils.h"
#include "utils/Utils.h"

#ifdef WINDOWS
#include <Windows.h>
#include <dpapi.h>
#endif

namespace {
constexpr std::string_view LOCAL_PIN_FILE_NAME = "local_pin.json";
constexpr int MAX_FAILED_ATTEMPTS = 5;
constexpr int LOCK_SECONDS = 60;

struct LocalPinData {
  bool enabled{};
  std::string userName{};
  std::string pin{};
  std::string password{};
  int failedAttempts{};
  int64_t lockUntilMs{};
};

std::filesystem::path GetFilePath() {
  return AppSettings::GetBaseDir() / LOCAL_PIN_FILE_NAME;
}

#ifdef WINDOWS
class LocalPinFileAccessGuard {
public:
  explicit LocalPinFileAccessGuard(const std::filesystem::path &filePath) : m_FilePath(filePath) {
    if(std::filesystem::exists(m_FilePath))
      PairedDevicesStorage::ProtectFile(m_FilePath.string(), false);
  }

  ~LocalPinFileAccessGuard() {
    if(!std::filesystem::exists(m_FilePath))
      return;
    try {
      PairedDevicesStorage::ProtectFile(m_FilePath.string(), true);
    } catch(const std::exception &ex) {
      spdlog::error("Failed restoring local PIN storage permissions: {}", ex.what());
    }
  }

  LocalPinFileAccessGuard(const LocalPinFileAccessGuard &) = delete;
  LocalPinFileAccessGuard &operator=(const LocalPinFileAccessGuard &) = delete;

private:
  std::filesystem::path m_FilePath;
};

std::optional<std::vector<uint8_t>> ProtectData(const std::string &plainText) {
  DATA_BLOB input{};
  input.pbData = reinterpret_cast<BYTE *>(const_cast<char *>(plainText.data()));
  input.cbData = static_cast<DWORD>(plainText.size());

  DATA_BLOB output{};
  if(!CryptProtectData(&input, L"PC Bio Unlock local PIN", nullptr, nullptr, nullptr, CRYPTPROTECT_LOCAL_MACHINE, &output))
    return {};

  std::vector<uint8_t> result(output.pbData, output.pbData + output.cbData);
  LocalFree(output.pbData);
  return result;
}

std::optional<std::string> UnprotectData(const std::vector<uint8_t> &protectedData) {
  DATA_BLOB input{};
  input.pbData = const_cast<BYTE *>(protectedData.data());
  input.cbData = static_cast<DWORD>(protectedData.size());

  DATA_BLOB output{};
  if(!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, 0, &output))
    return {};

  std::string result(reinterpret_cast<char *>(output.pbData), output.cbData);
  LocalFree(output.pbData);
  return result;
}
#endif

std::optional<LocalPinData> LoadData() {
  try {
    auto filePath = GetFilePath();
    if(!std::filesystem::exists(filePath))
      return {};

#ifdef WINDOWS
    LocalPinFileAccessGuard accessGuard(filePath);
#endif
    auto jsonData = Shell::ReadBytes(filePath);
    auto json = nlohmann::json::parse(jsonData);
    auto protectedHex = json.value("protectedData", std::string());
    if(protectedHex.empty())
      return {};

#ifdef WINDOWS
    auto protectedBytes = StringUtils::FromHexString(protectedHex);
    auto plainText = UnprotectData(protectedBytes);
    if(!plainText.has_value())
      return {};

    auto plainJson = nlohmann::json::parse(plainText.value());
    LocalPinData data{};
    data.enabled = plainJson.value("enabled", false);
    data.userName = plainJson.value("userName", std::string());
    data.pin = plainJson.value("pin", std::string());
    data.password = plainJson.value("password", std::string());
    data.failedAttempts = plainJson.value("failedAttempts", 0);
    data.lockUntilMs = plainJson.value("lockUntilMs", static_cast<int64_t>(0));
    return data;
#else
    return {};
#endif
  } catch(const std::exception &ex) {
    spdlog::error("Failed reading local PIN storage: {}", ex.what());
    return {};
  }
}

bool SaveData(const LocalPinData &data) {
  try {
#ifdef WINDOWS
    nlohmann::json plainJson = {{"enabled", data.enabled},
                                {"userName", data.userName},
                                {"pin", data.pin},
                                {"password", data.password},
                                {"failedAttempts", data.failedAttempts},
                                {"lockUntilMs", data.lockUntilMs}};
    auto protectedBytes = ProtectData(plainJson.dump());
    if(!protectedBytes.has_value())
      return false;

    nlohmann::json json = {{"protectedData", StringUtils::ToHexString(protectedBytes.value())}};
    auto baseDir = AppSettings::GetBaseDir();
    if(!std::filesystem::exists(baseDir))
      Shell::CreateDir(baseDir);

    auto filePath = GetFilePath();
    LocalPinFileAccessGuard accessGuard(filePath);
    auto jsonStr = json.dump();
    Shell::WriteBytes(filePath, {jsonStr.begin(), jsonStr.end()});
    PairedDevicesStorage::ProtectFile(filePath.string(), true);
    return true;
#else
    return false;
#endif
  } catch(const std::exception &ex) {
    spdlog::error("Failed writing local PIN storage: {}", ex.what());
    return false;
  }
}

bool IsPinShapeValid(const std::string &pin) {
  if(pin.size() != LocalPinStorage::PIN_LENGTH)
    return false;
  return std::ranges::all_of(pin, [](char c) { return c >= '0' && c <= '9'; });
}
}

bool LocalPinStorage::IsEnabledForUser(const std::string &userName) {
  auto data = LoadData();
  return data.has_value() && data->enabled && StringUtils::ToLower(data->userName) == StringUtils::ToLower(userName);
}

std::optional<std::string> LocalPinStorage::GetConfiguredUserName() {
  auto data = LoadData();
  if(!data.has_value() || !data->enabled)
    return {};
  return data->userName;
}

bool LocalPinStorage::Save(const std::string &userName, const std::string &pin, const std::string &password) {
  if(userName.empty() || password.empty() || !IsPinShapeValid(pin))
    return false;
  return SaveData({true, userName, pin, password, 0, 0});
}

bool LocalPinStorage::Clear() {
  try {
    auto filePath = GetFilePath();
    if(std::filesystem::exists(filePath)) {
      LocalPinFileAccessGuard accessGuard(filePath);
      Shell::RemoveFile(filePath);
    }
    return true;
  } catch(const std::exception &ex) {
    spdlog::error("Failed clearing local PIN storage: {}", ex.what());
    return false;
  }
}

LocalPinUnlockResult LocalPinStorage::TryUnlock(const std::string &userName, const std::string &pin) {
  auto data = LoadData();
  if(!data.has_value() || !data->enabled || StringUtils::ToLower(data->userName) != StringUtils::ToLower(userName))
    return {LocalPinResult::NOT_ENABLED};

  auto now = Utils::GetCurrentTimeMs();
  if(data->lockUntilMs > now) {
    auto remaining = static_cast<int>((data->lockUntilMs - now + 999) / 1000);
    return {LocalPinResult::LOCKED, {}, data->failedAttempts, remaining};
  }

  if(pin == data->pin) {
    data->failedAttempts = 0;
    data->lockUntilMs = 0;
    SaveData(*data);
    return {LocalPinResult::SUCCESS, data->password};
  }

  data->failedAttempts++;
  if(data->failedAttempts >= MAX_FAILED_ATTEMPTS) {
    data->failedAttempts = 0;
    data->lockUntilMs = now + LOCK_SECONDS * 1000;
    SaveData(*data);
    return {LocalPinResult::LOCKED, {}, 0, LOCK_SECONDS};
  }

  SaveData(*data);
  return {LocalPinResult::INVALID_PIN, {}, data->failedAttempts};
}
