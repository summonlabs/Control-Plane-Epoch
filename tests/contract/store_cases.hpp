// Files of a store as the contract suites open, commit and recovery see them.
#pragma once

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "authority_store.hpp"
#include "control_plane_epoch/control_plane_epoch.hpp"
#include "durable.hpp"
#include "fault.hpp"
#include "image.hpp"
#include "test_harness.hpp"
#include "test_support.hpp"

namespace store_cases {

using namespace dccp::epoch;
namespace fs = std::filesystem;

inline StoreOpenOptions options_for(const fs::path& directory,
                                    RecoveryPolicy policy = RecoveryPolicy::RefuseOnDamage,
                                    StoreOpenMode mode = StoreOpenMode::ReadWrite) {
  StoreOpenOptions options;
  options.directory = directory;
  options.recovery_policy = policy;
  options.mode = mode;
  return options;
}

inline fs::path in(const fs::path& directory, std::string_view name) { return directory / std::string(name); }
inline fs::path live_of(const fs::path& directory) { return in(directory, StoreLayout::snapshot_file); }
inline fs::path previous_of(const fs::path& directory) { return in(directory, StoreLayout::previous_snapshot_file); }
inline fs::path floor_of(const fs::path& directory) { return in(directory, StoreLayout::floor_file); }

inline std::string read_text(const fs::path& path) {
  std::ifstream input(path, std::ios::binary);
  std::ostringstream text;
  text << input.rdbuf();
  return text.str();
}

inline void write_text(const fs::path& path, const std::string& text) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  output.write(text.data(), static_cast<std::streamsize>(text.size()));
  output.close();
  if (!output) {
    throw cpe_test::Failure("could not write a file of the case");
  }
}

/// Every file below the directory with its bytes, the lock file left out.
inline std::map<std::string, std::string> content_of(const fs::path& directory) {
  std::map<std::string, std::string> files;
  for (const fs::directory_entry& entry : fs::recursive_directory_iterator(directory)) {
    if (entry.is_regular_file() && entry.path().filename() != fs::path(StoreLayout::lock_file)) {
      files[entry.path().lexically_relative(directory).generic_string()] = read_text(entry.path());
    }
  }
  return files;
}

inline std::string flipped(std::string bytes) {
  bytes.back() = static_cast<char>(static_cast<unsigned char>(bytes.back()) ^ 0x5Au);
  return bytes;
}

inline detail::FileEnvelope envelope_of(const std::string& bytes) {
  const auto view = std::as_bytes(std::span<const char>(bytes.data(), bytes.size()));
  return detail::decode_envelope(view, bytes.size());
}

inline std::string floor_text(const detail::FloorData& floor) {
  detail::FileEnvelope envelope;
  envelope.generation = floor.generation;
  envelope.epoch = floor.epoch;
  envelope.payload = detail::encode_floor(floor);
  const std::vector<std::byte> bytes = detail::encode_envelope(envelope, 1u << 16);
  return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

inline Status initialize(ControlPlaneEpochAuthority& authority) {
  InitializeDomainRequest request;
  request.domain = cpe_test::domain_id();
  request.authority_root = cpe_test::controller_id("authority-root");
  request.provenance = cpe_test::provenance_input("operator", ProvenanceSourceKind::Initialization);
  request.scopes = cpe_test::scope_list(cpe_test::default_scopes());
  return authority.initialize(std::move(request));
}

inline RegisterControllerRequest registration(const std::string& controller) {
  RegisterControllerRequest request;
  request.controller = cpe_test::controller_id(controller);
  request.provenance = cpe_test::provenance_input(controller, ProvenanceSourceKind::Controller);
  return request;
}

/// The code an open is refused with, and nothing when it succeeds.
inline std::optional<ErrorCode> refusal(const StoreOpenOptions& options) {
  try {
    ControlPlaneEpochAuthority authority(options);
    return std::nullopt;
  } catch (const EpochError& error) {
    return error.code();
  }
}

inline std::string token_of(const std::optional<ErrorCode>& code) {
  return code.has_value() ? Explanation(*code, "").to_string() + " (" + std::to_string(static_cast<int>(*code)) + ")"
                          : std::string("opened");
}

#if defined(_WIN32)
/// A file another program keeps open, with what it shares.
class HeldFile {
 public:
  HeldFile(const fs::path& path, DWORD share)
      : handle_(::CreateFileW(path.c_str(), GENERIC_READ, share, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                              nullptr)) {
    if (handle_ == INVALID_HANDLE_VALUE) {
      throw cpe_test::Failure("could not hold a file open");
    }
  }
  ~HeldFile() { ::CloseHandle(handle_); }
  HeldFile(const HeldFile&) = delete;
  HeldFile& operator=(const HeldFile&) = delete;

 private:
  HANDLE handle_;
};
#endif

}  // namespace store_cases
