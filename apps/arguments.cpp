// Control Plane Epoch 1.0.0 - Summon Software Labs
// Strict command-line parsing for the first-party tools.
#include "arguments.hpp"

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <fstream>

#include "control_plane_epoch/error.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace cpe_app {
namespace {

[[nodiscard]] bool is_option(std::string_view text) {
  return text.size() > 2 && text[0] == '-' && text[1] == '-';
}

[[nodiscard]] bool is_switch(std::string_view name) {
  return name == "help" || name == "init" || name == "read-only" || name == "await-stdin";
}

[[nodiscard]] bool contains(const std::vector<std::string_view>& names, std::string_view name) {
  return std::find(names.begin(), names.end(), name) != names.end();
}

[[nodiscard]] std::string next_temporary_suffix() {
  static std::atomic<unsigned long> counter{0};
#if defined(_WIN32)
  const unsigned long process = ::GetCurrentProcessId();
#else
  const auto process = static_cast<unsigned long>(::getpid());
#endif
  return ".tmp." + std::to_string(process) + "." + std::to_string(counter.fetch_add(1) + 1);
}

#if defined(_WIN32)

/// Creates the file, which must not exist yet, and flushes the text to the device.
[[nodiscard]] bool write_new_file(const std::filesystem::path& path, const std::string& text) {
  const HANDLE file = ::CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) {
    return false;
  }
  DWORD written = 0;
  const bool complete =
      ::WriteFile(file, text.data(), static_cast<DWORD>(text.size()), &written, nullptr) != 0 &&
      written == text.size() && ::FlushFileBuffers(file) != 0;
  const bool closed = ::CloseHandle(file) != 0;
  if (!complete || !closed) {
    ::DeleteFileW(path.c_str());
    return false;
  }
  return true;
}

/// Gives the file its name. A reader that has the old file open for a moment
/// makes Windows refuse the replacement, so that case is tried again.
[[nodiscard]] bool publish_file(const std::filesystem::path& temporary, const std::filesystem::path& target) {
  for (int attempt = 0; attempt < 20; ++attempt) {
    if (::MoveFileExW(temporary.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0) {
      return true;
    }
    const unsigned long error = ::GetLastError();
    if (error != ERROR_ACCESS_DENIED && error != ERROR_SHARING_VIOLATION && error != ERROR_LOCK_VIOLATION) {
      break;
    }
    ::Sleep(5);
  }
  ::DeleteFileW(temporary.c_str());
  return false;
}

#else

/// Creates the file, which must not exist yet, and flushes the text to the device.
[[nodiscard]] bool write_new_file(const std::filesystem::path& path, const std::string& text) {
  const int file = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
  if (file < 0) {
    return false;
  }
  std::size_t offset = 0;
  while (offset < text.size()) {
    const ssize_t written = ::write(file, text.data() + offset, text.size() - offset);
    if (written < 0 && errno == EINTR) {
      continue;
    }
    if (written <= 0) {
      break;
    }
    offset += static_cast<std::size_t>(written);
  }
  const bool complete = offset == text.size() && ::fsync(file) == 0;
  const bool closed = ::close(file) == 0;
  if (!complete || !closed) {
    ::unlink(path.c_str());
    return false;
  }
  return true;
}

[[nodiscard]] bool publish_file(const std::filesystem::path& temporary, const std::filesystem::path& target) {
  if (::rename(temporary.c_str(), target.c_str()) != 0) {
    ::unlink(temporary.c_str());
    return false;
  }
  const std::filesystem::path directory = target.has_parent_path() ? target.parent_path() : std::filesystem::path(".");
  const int handle = ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (handle >= 0) {
    ::fsync(handle);
    ::close(handle);
  }
  return true;
}

#endif

}  // namespace

Arguments Arguments::parse(int argc, const char* const* argv) {
  Arguments arguments;
  for (int index = 1; index < argc; ++index) {
    const std::string_view token(argv[index]);
    if (!is_option(token)) {
      arguments.positionals_.emplace_back(token);
      continue;
    }

    const std::string name(token.substr(2));
    const std::size_t equals = name.find('=');
    std::string key = equals == std::string::npos ? name : name.substr(0, equals);
    std::string value;
    if (is_switch(key)) {
      if (equals != std::string::npos) {
        throw UsageError("option --" + key + " takes no value");
      }
    } else if (equals != std::string::npos) {
      value = name.substr(equals + 1);
    } else if (index + 1 < argc && !is_option(std::string_view(argv[index + 1]))) {
      value = argv[++index];
    }

    if (key.empty()) {
      throw UsageError("an option name is empty");
    }
    for (const auto& existing : arguments.options_) {
      if (existing.first == key) {
        throw UsageError("option --" + key + " was supplied more than once");
      }
    }
    arguments.options_.emplace_back(std::move(key), std::move(value));
  }
  return arguments;
}

Arguments Arguments::from_command_line(int argc, const char* const* argv) {
#if defined(_WIN32)
  int count = 0;
  wchar_t** words = ::CommandLineToArgvW(::GetCommandLineW(), &count);
  if (words == nullptr) {
    return parse(argc, argv);
  }
  struct WordsGuard {
    wchar_t** value;
    ~WordsGuard() { ::LocalFree(value); }
  } const guard{words};

  std::vector<std::string> storage;
  for (int index = 0; index < count; ++index) {
    const int length =
        ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, words[index], -1, nullptr, 0, nullptr, nullptr);
    if (length <= 0) {
      throw UsageError("argument " + std::to_string(index) + " is not valid text");
    }
    std::string word(static_cast<std::size_t>(length), '\0');
    ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, words[index], -1, word.data(), length, nullptr, nullptr);
    word.pop_back();  // the terminating zero
    storage.push_back(std::move(word));
  }
  std::vector<const char*> pointers;
  for (const std::string& word : storage) {
    pointers.push_back(word.c_str());
  }
  return parse(static_cast<int>(pointers.size()), pointers.data());
#else
  return parse(argc, argv);
#endif
}

void Arguments::expect(const std::vector<std::string_view>& required, const std::vector<std::string_view>& optional,
                       std::size_t positional_count) const {
  for (const auto& option : options_) {
    if (!contains(required, option.first) && !contains(optional, option.first)) {
      throw UsageError("option --" + option.first + " is not known here");
    }
    if (option.second.empty() && !is_switch(option.first)) {
      throw UsageError("option --" + option.first + " requires a value");
    }
  }
  for (const std::string_view name : required) {
    if (!has(name)) {
      throw UsageError("option --" + std::string(name) + " is required");
    }
  }
  if (positionals_.size() > positional_count) {
    throw UsageError("unexpected argument '" + positionals_[positional_count] + "'");
  }
}

bool Arguments::at_most_one_of(std::string_view first, std::string_view second) const {
  if (has(first) && has(second)) {
    throw UsageError("options --" + std::string(first) + " and --" + std::string(second) + " exclude each other");
  }
  return has(first) || has(second);
}

std::filesystem::path Arguments::path_of(const std::string& text) {
#if defined(_WIN32)
  return std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(text.data()), text.size()));
#else
  return std::filesystem::path(text);
#endif
}

bool Arguments::has(std::string_view name) const {
  for (const auto& option : options_) {
    if (option.first == name) {
      return true;
    }
  }
  return false;
}

std::optional<std::string> Arguments::get(std::string_view name) const {
  for (const auto& option : options_) {
    if (option.first == name) {
      return option.second;
    }
  }
  return std::nullopt;
}

std::string Arguments::require(std::string_view name) const {
  for (const auto& option : options_) {
    if (option.first == name) {
      if (option.second.empty()) {
        throw UsageError("option --" + std::string(name) + " requires a value");
      }
      return option.second;
    }
  }
  throw UsageError("option --" + std::string(name) + " is required");
}

std::optional<std::uint64_t> Arguments::get_unsigned(std::string_view name) const {
  const std::optional<std::string> text = get(name);
  if (!text.has_value()) {
    return std::nullopt;
  }
  if (text->empty() || text->size() > 20) {
    throw UsageError("option --" + std::string(name) + " is not an unsigned integer");
  }
  if (text->size() > 1 && text->front() == '0') {
    throw UsageError("option --" + std::string(name) + " must not have leading zeros");
  }
  std::uint64_t value = 0;
  for (const char character : *text) {
    if (character < '0' || character > '9') {
      throw UsageError("option --" + std::string(name) + " is not an unsigned integer");
    }
    const auto digit = static_cast<std::uint64_t>(character - '0');
    if (value > (UINT64_MAX - digit) / 10u) {
      throw UsageError("option --" + std::string(name) + " overflows an unsigned integer");
    }
    value = (value * 10u) + digit;
  }
  return value;
}

std::uint64_t Arguments::require_unsigned(std::string_view name, std::uint64_t default_value) const {
  const std::optional<std::uint64_t> value = get_unsigned(name);
  return value.has_value() ? *value : default_value;
}

std::vector<std::string> Arguments::require_list(std::string_view name) const {
  const std::string text = require(name);
  std::vector<std::string> parts;
  std::size_t start = 0;
  while (true) {
    const std::size_t comma = text.find(',', start);
    const std::string part =
        comma == std::string::npos ? text.substr(start) : text.substr(start, comma - start);
    if (part.empty()) {
      throw UsageError("option --" + std::string(name) + " contains an empty list element");
    }
    parts.push_back(part);
    if (comma == std::string::npos) {
      break;
    }
    start = comma + 1;
  }
  return parts;
}

std::string Arguments::read_argument_file(const std::string& path) {
  std::error_code error;
  const auto size = std::filesystem::file_size(path_of(path), error);
  if (error) {
    throw UsageError("could not read '" + path + "'");
  }
  if (size > 64u * 1024u) {
    throw UsageError("'" + path + "' is larger than the accepted argument size");
  }
  std::ifstream stream(path_of(path), std::ios::binary);
  if (!stream) {
    throw UsageError("could not open '" + path + "'");
  }
  std::string text(static_cast<std::size_t>(size), '\0');
  stream.read(text.data(), static_cast<std::streamsize>(text.size()));
  if (!stream && !stream.eof()) {
    throw UsageError("could not read '" + path + "'");
  }
  while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) {
    text.pop_back();
  }
  if (text.empty()) {
    throw UsageError("'" + path + "' is empty");
  }
  return text;
}

void Arguments::write_argument_file(const std::string& path, std::string_view text) {
  const std::filesystem::path target = path_of(path);
  std::filesystem::path temporary = target;
  temporary += next_temporary_suffix();
  if (!write_new_file(temporary, std::string(text) + '\n') || !publish_file(temporary, target)) {
    throw dccp::epoch::EpochError(dccp::epoch::ErrorCode::WriteFailed, "could not write '" + path + "'");
  }
}

}  // namespace cpe_app
