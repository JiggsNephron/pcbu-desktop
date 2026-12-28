#include "LocalPinStorage.h"

#include <algorithm>
#include <filesystem>
#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include "AppSettings.h"
#include "shell/Shell.h"
#include "utils/StringUtils.h"
#include "utils/Utils.h"

#ifdef WINDOWS
#include <Windows.h>
#include <dpapi.h>
#include <sddl.h>
#include <fstream>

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

// Machine-scoped DPAPI needs a private file even while it is being written.
// Never temporarily grant access to the Users group.
HANDLE CreatePrivateFile(const std::filesystem::path &path, DWORD flags) {
  PSECURITY_DESCRIPTOR descriptor{};
  if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr))
    return INVALID_HANDLE_VALUE;
  SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
  auto file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, &attributes, CREATE_NEW, flags, nullptr);
  LocalFree(descriptor);
  return file;
}

// Serialize attempts across Windows sessions, including updates to the failure counter.
struct PinTransaction {
  HANDLE file{INVALID_HANDLE_VALUE};
  PinTransaction() {
    try {
      auto path = GetFilePath();
      path += L".lock";
      file = CreatePrivateFile(path, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE);
    } catch(...) {}
  }
  ~PinTransaction() {
    if(file != INVALID_HANDLE_VALUE)
      CloseHandle(file);
  }
  explicit operator bool() const { return file != INVALID_HANDLE_VALUE; }
};

bool WritePrivateFile(const std::filesystem::path &path, const std::string &bytes) {
  auto temp = path;
  temp += L"." + std::to_wstring(GetCurrentProcessId()) + L".tmp";
  auto file = CreatePrivateFile(temp, FILE_ATTRIBUTE_NORMAL);
  if(file == INVALID_HANDLE_VALUE)
    return false;
  DWORD written{};
  bool ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) && written == bytes.size() && FlushFileBuffers(file);
  CloseHandle(file);
  if(ok && MoveFileExW(temp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
    return true;
  DeleteFileW(temp.c_str());
  return false;
}

bool IsPinShapeValid(const std::string &pin);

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
  SecureZeroMemory(output.pbData, output.cbData);
  LocalFree(output.pbData);
  return result;
}

std::optional<LocalPinData> LoadData() {
  try {
    auto filePath = GetFilePath();
    if(!std::filesystem::exists(filePath))
      return {};

    std::ifstream input(filePath, std::ios::binary);
    if(!input)
      return {};
    auto json = nlohmann::json::parse(input);
    auto protectedHex = json.value("protectedData", std::string());
    if(protectedHex.empty())
      return {};

    auto protectedBytes = StringUtils::FromHexString(protectedHex);
    auto plainText = UnprotectData(protectedBytes);
    if(!plainText.has_value())
      return {};

    auto plainJson = nlohmann::json::parse(plainText.value());
    SecureZeroMemory(plainText->data(), plainText->size());
    LocalPinData data{};
    data.enabled = plainJson.value("enabled", false);
    data.userName = plainJson.value("userName", std::string());
    data.pin = plainJson.value("pin", std::string());
    data.password = plainJson.value("password", std::string());
    data.failedAttempts = plainJson.value("failedAttempts", 0);
    data.lockUntilMs = plainJson.value("lockUntilMs", static_cast<int64_t>(0));
    if(!IsPinShapeValid(data.pin) || data.userName.empty() || data.password.empty() || data.failedAttempts < 0 || data.failedAttempts >= MAX_FAILED_ATTEMPTS)
      return {};
    return data;
  } catch(...) {
    spdlog::error("Failed reading local PIN storage.");
    return {};
  }
}

bool SaveData(const LocalPinData &data) {
  try {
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
    return WritePrivateFile(GetFilePath(), json.dump());
  } catch(...) {
    spdlog::error("Failed writing local PIN storage.");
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
  PinTransaction transaction;
  return transaction && SaveData({true, userName, pin, password, 0, 0});
}

bool LocalPinStorage::Clear() {
  try {
    auto filePath = GetFilePath();
    PinTransaction transaction;
    return transaction && (!std::filesystem::exists(filePath) || Shell::Remove(filePath));
  } catch(...) {
    spdlog::error("Failed clearing local PIN storage.");
    return false;
  }
}

LocalPinUnlockResult LocalPinStorage::TryUnlock(const std::string &userName, const std::string &pin) {
  PinTransaction transaction;
  if(!transaction)
    return {LocalPinResult::STORAGE_ERROR};
  auto data = LoadData();
  if(!data)
    return {LocalPinResult::STORAGE_ERROR};
  if(!data->enabled || StringUtils::ToLower(data->userName) != StringUtils::ToLower(userName))
    return {LocalPinResult::NOT_ENABLED};

  auto now = Utils::GetCurrentTimeMs();
  if(data->lockUntilMs > now) {
    auto remaining = static_cast<int>((data->lockUntilMs - now + 999) / 1000);
    return {LocalPinResult::LOCKED, {}, data->failedAttempts, remaining};
  }

  if(IsPinShapeValid(pin) && pin == data->pin) {
    if(!data->failedAttempts && !data->lockUntilMs)
      return {LocalPinResult::SUCCESS, data->password};
    data->failedAttempts = 0;
    data->lockUntilMs = 0;
    if(!SaveData(*data))
      return {LocalPinResult::STORAGE_ERROR};
    return {LocalPinResult::SUCCESS, data->password};
  }

  data->failedAttempts++;
  if(data->failedAttempts >= MAX_FAILED_ATTEMPTS) {
    data->failedAttempts = 0;
    data->lockUntilMs = now + LOCK_SECONDS * 1000;
    if(!SaveData(*data))
      return {LocalPinResult::STORAGE_ERROR};
    return {LocalPinResult::LOCKED, {}, 0, LOCK_SECONDS};
  }

  if(!SaveData(*data))
    return {LocalPinResult::STORAGE_ERROR};
  return {LocalPinResult::INVALID_PIN, {}, data->failedAttempts};
}

#else
bool LocalPinStorage::IsEnabledForUser(const std::string &) { return false; }
std::optional<std::string> LocalPinStorage::GetConfiguredUserName() { return {}; }
bool LocalPinStorage::Save(const std::string &, const std::string &, const std::string &) { return false; }
bool LocalPinStorage::Clear() { return false; }
LocalPinUnlockResult LocalPinStorage::TryUnlock(const std::string &, const std::string &) { return {LocalPinResult::NOT_ENABLED}; }
#endif
