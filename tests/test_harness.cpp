// Control Plane Epoch 1.0.0 - Summon Software Labs
// Test harness implementation: registry, temporary directories, and real
// operating-system child processes.
#include "test_harness.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <iostream>
#include <random>
#include <sstream>

#include "control_plane_epoch/error.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace cpe_test {
namespace {

[[nodiscard]] std::string random_suffix() {
  std::random_device device;
  std::mt19937_64 generator(device());
  std::uniform_int_distribution<std::uint64_t> distribution;
  std::ostringstream stream;
  stream << std::hex << distribution(generator);
  return stream.str();
}

#if defined(_WIN32)

/// Text of an argument for the operating system: UTF-8, or the code page for a
/// caller that passes path::string().
[[nodiscard]] std::wstring wide(const std::string& text) {
  if (text.empty()) {
    return std::wstring();
  }
  UINT code_page = CP_UTF8;
  int length = ::MultiByteToWideChar(code_page, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                                     nullptr, 0);
  if (length <= 0) {
    code_page = CP_ACP;
    length = ::MultiByteToWideChar(code_page, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
  }
  std::wstring result(static_cast<std::size_t>(length), L'\0');
  ::MultiByteToWideChar(code_page, 0, text.data(), static_cast<int>(text.size()), result.data(), length);
  return result;
}

/// Quotes one argument so that the child's start code reads exactly this text:
/// backslashes count only in front of a quotation mark, where they are doubled.
void append_quoted(std::wstring& command, const std::wstring& argument) {
  command.push_back(L'"');
  std::size_t backslashes = 0;
  for (const wchar_t character : argument) {
    if (character == L'\\') {
      ++backslashes;
      continue;
    }
    command.append(character == L'"' ? (backslashes * 2) + 1 : backslashes, L'\\');
    backslashes = 0;
    command.push_back(character);
  }
  command.append(backslashes * 2, L'\\');
  command.push_back(L'"');
}

[[nodiscard]] std::wstring command_line(const std::filesystem::path& executable,
                                        const std::vector<std::string>& arguments) {
  std::wstring command = L"\"" + executable.wstring() + L"\"";
  for (const std::string& argument : arguments) {
    command.push_back(L' ');
    append_quoted(command, wide(argument));
  }
  return command;
}

#endif

}  // namespace

void fail(const char* file, int line, const std::string& expression, const std::string& detail) {
  std::ostringstream stream;
  stream << file << ':' << line << ": requirement failed: " << expression;
  if (!detail.empty()) {
    stream << " [" << detail << ']';
  }
  throw Failure(stream.str());
}

std::vector<TestCase>& registry() {
  static std::vector<TestCase> cases;
  return cases;
}

Registrar::Registrar(const char* suite, const char* name, std::function<void()> body) {
  registry().push_back(TestCase{suite, name, std::move(body)});
}

int run_all(const std::string& filter, const std::string& skip) {
  int failures = 0;
  int executed = 0;
  const auto& cases = registry();
  for (const TestCase& test : cases) {
    const std::string full = test.suite + "." + test.name;
    if (!filter.empty() && full.find(filter) == std::string::npos) {
      continue;
    }
    if (!skip.empty() && full.find(skip) != std::string::npos) {
      std::cout << "[skip] " << full << '\n';
      continue;
    }
    ++executed;
    try {
      test.body();
      std::cout << "[pass] " << full << '\n';
    } catch (const std::exception& error) {
      ++failures;
      std::cout << "[fail] " << full << ": " << error.what() << '\n';
    }
  }
  std::cout << "executed=" << executed << " failed=" << failures << '\n';
  std::cout.flush();
  if (executed == 0) {
    std::cout << "[fail] no test cases matched filter '" << filter << "'\n";
    return 1;
  }
  return failures;
}

int run_case(const std::string& name) {
  int executed = 0;
  int failures = 0;
  for (const TestCase& test : registry()) {
    if (test.name != name) {
      continue;
    }
    ++executed;
    try {
      test.body();
      std::cout << "[pass] " << test.suite << '.' << test.name << '\n';
    } catch (const std::exception& error) {
      ++failures;
      std::cout << "[fail] " << test.suite << '.' << test.name << ": " << error.what() << '\n';
    }
  }
  std::cout << "executed=" << executed << " failed=" << failures << '\n';
  std::cout.flush();
  return executed == 0 ? 2 : failures;
}

TempDirectory::TempDirectory() {
  const std::filesystem::path base = std::filesystem::temp_directory_path();
  path_ = base / ("control-plane-epoch-test-" + random_suffix());
  std::error_code error;
  std::filesystem::create_directories(path_, error);
  if (error) {
    throw Failure("could not create temporary directory " + path_.string() + ": " + error.message());
  }
}

TempDirectory::~TempDirectory() {
  std::error_code error;
  std::filesystem::remove_all(path_, error);
}

std::filesystem::path TempDirectory::file(const std::string& name) const { return path_ / name; }

#if defined(_WIN32)

ChildProcess::ChildProcess(const std::filesystem::path& executable, const std::vector<std::string>& arguments,
                           bool output_readable) {
  SECURITY_ATTRIBUTES attributes{};
  attributes.nLength = sizeof(attributes);
  attributes.bInheritHandle = TRUE;

  HANDLE stdout_read = nullptr;
  HANDLE stdout_write = nullptr;
  HANDLE stdin_read = nullptr;
  HANDLE stdin_write = nullptr;
  if (::CreatePipe(&stdout_read, &stdout_write, &attributes, 0) == 0 ||
      ::CreatePipe(&stdin_read, &stdin_write, &attributes, 0) == 0) {
    throw Failure("could not create child pipes");
  }
  ::SetHandleInformation(stdout_read, HANDLE_FLAG_INHERIT, 0);
  ::SetHandleInformation(stdin_write, HANDLE_FLAG_INHERIT, 0);
  if (!output_readable) {
    ::CloseHandle(stdout_read);
    stdout_read = nullptr;
  }

  // The child inherits exactly these two handles. Without the list it would also
  // take the pipe ends of a child that another thread is starting right now, and
  // that child's output would never end.
  HANDLE inherited[] = {stdout_write, stdin_read};
  SIZE_T list_bytes = 0;
  ::InitializeProcThreadAttributeList(nullptr, 1, 0, &list_bytes);
  std::vector<unsigned char> list_storage(list_bytes);
  auto* list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(list_storage.data());
  const bool listed = ::InitializeProcThreadAttributeList(list, 1, 0, &list_bytes) != 0;
  const bool ready = listed && ::UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited,
                                                           sizeof(inherited), nullptr, nullptr) != 0;

  STARTUPINFOEXW startup{};
  startup.StartupInfo.cb = sizeof(startup);
  startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  startup.StartupInfo.hStdOutput = stdout_write;
  startup.StartupInfo.hStdError = stdout_write;
  startup.StartupInfo.hStdInput = stdin_read;
  startup.lpAttributeList = list;

  std::wstring command = command_line(executable, arguments);
  PROCESS_INFORMATION process{};
  const BOOL created = ready ? ::CreateProcessW(nullptr, command.data(), nullptr, nullptr, TRUE,
                                                CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr,
                                                &startup.StartupInfo, &process)
                             : FALSE;
  const unsigned long error = ::GetLastError();
  if (listed) {
    ::DeleteProcThreadAttributeList(list);
  }
  ::CloseHandle(stdout_write);
  ::CloseHandle(stdin_read);
  if (created == 0) {
    if (stdout_read != nullptr) {
      ::CloseHandle(stdout_read);
    }
    ::CloseHandle(stdin_write);
    throw Failure("could not start a child process (error " + std::to_string(error) + ")");
  }

  ::CloseHandle(process.hThread);
  process_ = process.hProcess;
  process_id_ = static_cast<std::uint32_t>(process.dwProcessId);
  stdout_read_ = stdout_read;
  stdin_write_ = stdin_write;
}

void ChildProcess::close_handles() noexcept {
  if (stdout_read_ != nullptr) {
    ::CloseHandle(static_cast<HANDLE>(stdout_read_));
    stdout_read_ = nullptr;
  }
  if (stdin_write_ != nullptr) {
    ::CloseHandle(static_cast<HANDLE>(stdin_write_));
    stdin_write_ = nullptr;
  }
}

ChildProcess::~ChildProcess() {
  if (process_ != nullptr) {
    if (!reaped_) {
      ::TerminateProcess(static_cast<HANDLE>(process_), 1);
      ::WaitForSingleObject(static_cast<HANDLE>(process_), INFINITE);
    }
    ::CloseHandle(static_cast<HANDLE>(process_));
    process_ = nullptr;
  }
  close_handles();
}

bool ChildProcess::exited() {
  if (reaped_) {
    return true;
  }
  if (process_ == nullptr) {
    return true;
  }
  const DWORD status = ::WaitForSingleObject(static_cast<HANDLE>(process_), 0);
  if (status == WAIT_OBJECT_0) {
    DWORD code = 0;
    ::GetExitCodeProcess(static_cast<HANDLE>(process_), &code);
    exit_code_ = static_cast<int>(code);
    exited_ = true;
    return true;
  }
  return false;
}

bool ChildProcess::fill_buffer() {
  if (stdout_read_ == nullptr) {
    return false;
  }
  char buffer[512];
  DWORD read = 0;
  if (::ReadFile(static_cast<HANDLE>(stdout_read_), buffer, sizeof(buffer), &read, nullptr) == 0) {
    return false;
  }
  if (read == 0) {
    return false;
  }
  pending_.append(buffer, read);
  return true;
}

std::optional<std::string> ChildProcess::read_line() {
  while (true) {
    const std::size_t position = pending_.find('\n');
    if (position != std::string::npos) {
      std::string line = pending_.substr(0, position);
      pending_.erase(0, position + 1);
      if (!line.empty() && line.back() == '\r') {
        line.pop_back();
      }
      return line;
    }
    if (!fill_buffer()) {
      return std::nullopt;
    }
  }
}

std::vector<std::string> ChildProcess::read_all_lines() {
  std::vector<std::string> lines;
  while (true) {
    const std::optional<std::string> line = read_line();
    if (!line.has_value()) {
      break;
    }
    lines.push_back(*line);
  }
  return lines;
}

void ChildProcess::write_line(const std::string& line) {
  if (stdin_write_ == nullptr) {
    throw Failure("the child's standard input is closed");
  }
  std::string text = line;
  text.push_back('\n');
  DWORD written = 0;
  if (::WriteFile(static_cast<HANDLE>(stdin_write_), text.data(), static_cast<DWORD>(text.size()), &written,
                  nullptr) == 0 ||
      written != text.size()) {
    throw Failure("could not write to the child's standard input");
  }
}

void ChildProcess::close_stdin() noexcept {
  if (stdin_write_ != nullptr) {
    ::CloseHandle(static_cast<HANDLE>(stdin_write_));
    stdin_write_ = nullptr;
  }
}

void ChildProcess::close_stdout() noexcept {
  if (stdout_read_ != nullptr) {
    ::CloseHandle(static_cast<HANDLE>(stdout_read_));
    stdout_read_ = nullptr;
  }
}

void ChildProcess::terminate() {
  if (process_ != nullptr && !reaped_) {
    ::TerminateProcess(static_cast<HANDLE>(process_), 1);
  }
}

int ChildProcess::wait() {
  if (reaped_) {
    return exit_code_;
  }
  if (process_ == nullptr) {
    return exit_code_;
  }
  ::WaitForSingleObject(static_cast<HANDLE>(process_), INFINITE);
  DWORD code = 0;
  ::GetExitCodeProcess(static_cast<HANDLE>(process_), &code);
  exit_code_ = static_cast<int>(code);
  exited_ = true;
  reaped_ = true;
  return exit_code_;
}

bool ChildProcess::running() { return !exited(); }

#else

ChildProcess::ChildProcess(const std::filesystem::path& executable, const std::vector<std::string>& arguments,
                           bool output_readable) {
  // A child that has gone is a failed write here, not the end of the test program.
  ::signal(SIGPIPE, SIG_IGN);

  int stdout_pipe[2] = {-1, -1};
  int stdin_pipe[2] = {-1, -1};
  if (::pipe(stdout_pipe) != 0 || ::pipe(stdin_pipe) != 0) {
    throw Failure("could not create child pipes");
  }
  // No later child may hold these ends open: a closed standard input would never
  // become an end of input, and output would never end.
  for (const int descriptor : {stdout_pipe[0], stdout_pipe[1], stdin_pipe[0], stdin_pipe[1]}) {
    ::fcntl(descriptor, F_SETFD, FD_CLOEXEC);
  }
  if (!output_readable) {
    ::close(stdout_pipe[0]);
    stdout_pipe[0] = -1;
  }

  const pid_t pid = ::fork();
  if (pid < 0) {
    throw Failure("could not fork");
  }
  if (pid == 0) {
    ::signal(SIGPIPE, SIG_DFL);
    ::dup2(stdin_pipe[0], STDIN_FILENO);
    ::dup2(stdout_pipe[1], STDOUT_FILENO);
    ::dup2(stdout_pipe[1], STDERR_FILENO);

    std::vector<char*> argv;
    std::string program = executable.string();
    argv.push_back(program.data());
    std::vector<std::string> storage = arguments;
    for (std::string& argument : storage) {
      argv.push_back(argument.data());
    }
    argv.push_back(nullptr);
    ::execv(program.c_str(), argv.data());
    ::_exit(127);
  }

  ::close(stdin_pipe[0]);
  ::close(stdout_pipe[1]);
  process_id_ = static_cast<std::uint32_t>(pid);
  if (output_readable) {
    stdout_read_ = reinterpret_cast<void*>(static_cast<std::intptr_t>(stdout_pipe[0]));
  }
  stdin_write_ = reinterpret_cast<void*>(static_cast<std::intptr_t>(stdin_pipe[1]));
}

void ChildProcess::close_handles() noexcept {
  if (stdout_read_ != nullptr) {
    ::close(static_cast<int>(reinterpret_cast<std::intptr_t>(stdout_read_)));
    stdout_read_ = nullptr;
  }
  if (stdin_write_ != nullptr) {
    ::close(static_cast<int>(reinterpret_cast<std::intptr_t>(stdin_write_)));
    stdin_write_ = nullptr;
  }
}

ChildProcess::~ChildProcess() {
  if (!reaped_ && process_id_ != 0) {
    ::kill(static_cast<pid_t>(process_id_), SIGKILL);
    int status = 0;
    ::waitpid(static_cast<pid_t>(process_id_), &status, 0);
  }
  close_handles();
}

bool ChildProcess::exited() {
  if (reaped_) {
    return true;
  }
  int status = 0;
  const pid_t result = ::waitpid(static_cast<pid_t>(process_id_), &status, WNOHANG);
  if (result == static_cast<pid_t>(process_id_)) {
    exit_code_ = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    exited_ = true;
    reaped_ = true;
    return true;
  }
  return false;
}

bool ChildProcess::fill_buffer() {
  if (stdout_read_ == nullptr) {
    return false;
  }
  char buffer[512];
  ssize_t read = 0;
  do {
    read = ::read(static_cast<int>(reinterpret_cast<std::intptr_t>(stdout_read_)), buffer, sizeof(buffer));
  } while (read < 0 && errno == EINTR);
  if (read <= 0) {
    return false;
  }
  pending_.append(buffer, static_cast<std::size_t>(read));
  return true;
}

std::optional<std::string> ChildProcess::read_line() {
  while (true) {
    const std::size_t position = pending_.find('\n');
    if (position != std::string::npos) {
      std::string line = pending_.substr(0, position);
      pending_.erase(0, position + 1);
      if (!line.empty() && line.back() == '\r') {
        line.pop_back();
      }
      return line;
    }
    if (!fill_buffer()) {
      return std::nullopt;
    }
  }
}

std::vector<std::string> ChildProcess::read_all_lines() {
  std::vector<std::string> lines;
  while (true) {
    const std::optional<std::string> line = read_line();
    if (!line.has_value()) {
      break;
    }
    lines.push_back(*line);
  }
  return lines;
}

void ChildProcess::write_line(const std::string& line) {
  if (stdin_write_ == nullptr) {
    throw Failure("the child's standard input is closed");
  }
  const int descriptor = static_cast<int>(reinterpret_cast<std::intptr_t>(stdin_write_));
  std::string text = line;
  text.push_back('\n');
  std::size_t offset = 0;
  while (offset < text.size()) {
    const ssize_t written = ::write(descriptor, text.data() + offset, text.size() - offset);
    if (written < 0 && errno == EINTR) {
      continue;
    }
    if (written <= 0) {
      throw Failure("could not write to the child's standard input");
    }
    offset += static_cast<std::size_t>(written);
  }
}

void ChildProcess::close_stdin() noexcept {
  if (stdin_write_ != nullptr) {
    ::close(static_cast<int>(reinterpret_cast<std::intptr_t>(stdin_write_)));
    stdin_write_ = nullptr;
  }
}

void ChildProcess::close_stdout() noexcept {
  if (stdout_read_ != nullptr) {
    ::close(static_cast<int>(reinterpret_cast<std::intptr_t>(stdout_read_)));
    stdout_read_ = nullptr;
  }
}

void ChildProcess::terminate() {
  if (!reaped_ && process_id_ != 0) {
    ::kill(static_cast<pid_t>(process_id_), SIGKILL);
  }
}

int ChildProcess::wait() {
  if (reaped_) {
    return exit_code_;
  }
  int status = 0;
  while (::waitpid(static_cast<pid_t>(process_id_), &status, 0) < 0 && errno == EINTR) {
  }
  exit_code_ = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
  exited_ = true;
  reaped_ = true;
  return exit_code_;
}

bool ChildProcess::running() { return !exited(); }

#endif

}  // namespace cpe_test
