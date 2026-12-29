// Control Plane Epoch 1.0.0 - Summon Software Labs
// Internal blocking socket helpers.
#include "socket.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <mutex>
#include <system_error>
#include <thread>

#include "control_plane_epoch/error.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace dccp::epoch::net {
namespace {

#if defined(_WIN32)
using NativeSocket = SOCKET;
constexpr NativeSocket kInvalidSocket = INVALID_SOCKET;
#else
using NativeSocket = int;
constexpr NativeSocket kInvalidSocket = -1;
#endif

/// How long one wait lasts before a stop request is looked for again.
constexpr std::uint32_t kStopCheckMilliseconds = 50;

/// Waits without any progress after which a stopping runtime gives up on a peer
/// that does not read its answer.
constexpr int kStalledSendWaits = 20;

#if defined(MSG_NOSIGNAL)
constexpr int kSendFlags = MSG_NOSIGNAL;  // a vanished peer is an error, not a SIGPIPE
#else
constexpr int kSendFlags = 0;
#endif

std::once_flag g_init_once;

[[noreturn]] void throw_socket_error(ErrorCode code, std::string_view what, int error) {
#if defined(_WIN32)
  throw EpochError(code, std::string(what) + " failed with winsock error " + std::to_string(error));
#else
  throw EpochError(code,
                   std::string(what) + " failed: " + std::error_code(error, std::generic_category()).message());
#endif
}

void close_native(std::intptr_t handle) noexcept {
  if (handle < 0) {
    return;
  }
#if defined(_WIN32)
  ::closesocket(static_cast<NativeSocket>(handle));
#else
  ::close(static_cast<NativeSocket>(handle));
#endif
}

[[nodiscard]] bool interrupted(int error) noexcept {
#if defined(_WIN32)
  return error == WSAEINTR;
#else
  return error == EINTR;
#endif
}

[[nodiscard]] int last_socket_error() noexcept {
#if defined(_WIN32)
  return ::WSAGetLastError();
#else
  return errno;
#endif
}

[[nodiscard]] bool would_block(int error) noexcept {
#if defined(_WIN32)
  return error == WSAEWOULDBLOCK;
#else
  return error == EAGAIN || error == EWOULDBLOCK;
#endif
}

void set_blocking(NativeSocket socket, bool blocking) noexcept {
#if defined(_WIN32)
  u_long mode = blocking ? 0 : 1;
  ::ioctlsocket(socket, static_cast<long>(FIONBIO), &mode);
#else
  const int flags = ::fcntl(socket, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(socket, F_SETFL, blocking ? (flags & ~O_NONBLOCK) : (flags | O_NONBLOCK));
  }
#endif
}

/// Keeps a socket out of the child processes of this process. An inherited
/// listener would hold its port, and an inherited connection would stay open,
/// after this process has closed them.
void keep_from_children(NativeSocket socket) noexcept {
#if defined(_WIN32)
  ::SetHandleInformation(reinterpret_cast<HANDLE>(socket), HANDLE_FLAG_INHERIT, 0);
#else
  ::fcntl(socket, F_SETFD, FD_CLOEXEC);
#if defined(SO_NOSIGPIPE)
  int enabled = 1;
  ::setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
#endif
#endif
}

void pause_for(std::uint32_t milliseconds) {
  std::this_thread::sleep_for(std::chrono::milliseconds(milliseconds));
}

/// Waits until the socket is ready or the budget expires. A failing wait takes
/// its budget as well, so that no caller can spin on it.
[[nodiscard]] bool wait_ready(NativeSocket socket, bool to_send, std::uint32_t milliseconds) {
#if defined(_WIN32)
  WSAPOLLFD descriptor{};
  descriptor.fd = socket;
  descriptor.events = to_send ? POLLWRNORM : POLLRDNORM;
  const int ready = ::WSAPoll(&descriptor, 1, static_cast<INT>(milliseconds));
#else
  pollfd descriptor{};
  descriptor.fd = socket;
  descriptor.events = to_send ? POLLOUT : POLLIN;
  const int ready = ::poll(&descriptor, 1, static_cast<int>(milliseconds));
#endif
  if (ready < 0 && !interrupted(last_socket_error())) {
    pause_for(milliseconds);
  }
  return ready > 0;
}

}  // namespace

void ensure_initialized() {
  std::call_once(g_init_once, [] {
#if defined(_WIN32)
    WSADATA data{};
    const int result = ::WSAStartup(MAKEWORD(2, 2), &data);
    if (result != 0) {
      throw EpochError(ErrorCode::ListenFailed, "WSAStartup failed with error " + std::to_string(result));
    }
#endif
  });
}

Socket::~Socket() { close(); }

Socket::Socket(Socket&& other) noexcept : handle_(other.handle_), stop_(other.stop_) { other.handle_ = -1; }

Socket& Socket::operator=(Socket&& other) noexcept {
  if (this != &other) {
    close();
    handle_ = other.handle_;
    stop_ = other.stop_;
    other.handle_ = -1;
  }
  return *this;
}

bool Socket::valid() const noexcept { return handle_ >= 0; }

void Socket::close() noexcept {
  if (valid()) {
    close_native(handle_);
    handle_ = -1;
  }
}

void Socket::observe_stop(const std::atomic<bool>& stop) {
  stop_ = &stop;
  if (valid()) {
    set_blocking(static_cast<NativeSocket>(handle_), false);
  }
}

bool Socket::await_data() {
  while (valid()) {
    const bool stopping = stop_requested();
    if (wait_ready(static_cast<NativeSocket>(handle_), false, stopping ? 0 : kStopCheckMilliseconds)) {
      return true;
    }
    if (stopping) {
      return false;
    }
  }
  return true;
}

void Socket::finish_sending() noexcept {
  if (!valid()) {
    return;
  }
#if defined(_WIN32)
  ::shutdown(static_cast<NativeSocket>(handle_), SD_SEND);
#else
  ::shutdown(static_cast<NativeSocket>(handle_), SHUT_WR);
#endif
}

bool Socket::drained() noexcept {
  if (!valid()) {
    return true;
  }
  set_blocking(static_cast<NativeSocket>(handle_), false);
  std::array<char, 16384> dropped;
  for (int round = 0; round < 64; ++round) {
#if defined(_WIN32)
    const int received =
        ::recv(static_cast<NativeSocket>(handle_), dropped.data(), static_cast<int>(dropped.size()), 0);
#else
    const std::ptrdiff_t received = ::recv(static_cast<NativeSocket>(handle_), dropped.data(), dropped.size(), 0);
#endif
    if (received == 0) {
      return true;
    }
    if (received < 0) {
      const int error = last_socket_error();
      return !would_block(error) && !interrupted(error);
    }
  }
  return false;
}

void Socket::send_all(std::span<const std::byte> data) {
  if (!valid()) {
    throw EpochError(ErrorCode::SocketClosed, "send on a closed socket");
  }
  std::size_t offset = 0;
  int stalled = 0;
  while (offset < data.size()) {
    const std::size_t remaining = data.size() - offset;
#if defined(_WIN32)
    const int chunk = static_cast<int>(std::min<std::size_t>(remaining, 1u << 20));
    const int written = ::send(static_cast<NativeSocket>(handle_),
                               reinterpret_cast<const char*>(data.data() + offset), chunk, kSendFlags);
#else
    const std::size_t chunk = remaining;
    const std::ptrdiff_t written =
        ::send(static_cast<NativeSocket>(handle_), data.data() + offset, chunk, kSendFlags);
#endif
    if (written < 0) {
      const int error = last_socket_error();
      if (interrupted(error)) {
        continue;
      }
      if (would_block(error)) {
        if (stop_requested() && ++stalled > kStalledSendWaits) {
          throw EpochError(ErrorCode::WriteFailed, "the peer does not read its answer");
        }
        (void)wait_ready(static_cast<NativeSocket>(handle_), true, kStopCheckMilliseconds);
        continue;
      }
      throw_socket_error(ErrorCode::WriteFailed, "send", error);
    }
    if (written == 0) {
      throw EpochError(ErrorCode::WriteFailed, "send made no progress");
    }
    offset += static_cast<std::size_t>(written);
    stalled = 0;
  }
}

bool Socket::recv_exact(std::span<std::byte> data) {
  if (!valid()) {
    throw EpochError(ErrorCode::SocketClosed, "receive on a closed socket");
  }
  std::size_t offset = 0;
  while (offset < data.size()) {
    const std::size_t remaining = data.size() - offset;
#if defined(_WIN32)
    const int chunk = static_cast<int>(std::min<std::size_t>(remaining, 1u << 20));
    const int received = ::recv(static_cast<NativeSocket>(handle_),
                                reinterpret_cast<char*>(data.data() + offset), chunk, 0);
#else
    const std::ptrdiff_t received =
        ::recv(static_cast<NativeSocket>(handle_), data.data() + offset, remaining, 0);
#endif
    if (received < 0) {
      const int error = last_socket_error();
      if (interrupted(error)) {
        continue;
      }
      if (would_block(error)) {
        if (stop_requested()) {
          throw EpochError(ErrorCode::ServerStopping, "the runtime is shutting down");
        }
        (void)wait_ready(static_cast<NativeSocket>(handle_), false, kStopCheckMilliseconds);
        continue;
      }
      throw_socket_error(ErrorCode::ReadFailed, "receive", error);
    }
    if (received == 0) {
      if (offset == 0) {
        return false;  // clean close before any byte of this read arrived
      }
      throw EpochError(ErrorCode::FrameTruncated, "the peer closed the connection inside a frame");
    }
    offset += static_cast<std::size_t>(received);
  }
  return true;
}

Listener::~Listener() { close(); }

void Listener::bind_and_listen(const std::string& address, std::uint16_t port, int backlog) {
  ensure_initialized();
  if (valid()) {
    throw EpochError(ErrorCode::ListenFailed, "the listener is already bound");
  }

  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  hints.ai_flags = AI_PASSIVE;

  addrinfo* resolved = nullptr;
  const std::string service = std::to_string(port);
  const int lookup = ::getaddrinfo(address.empty() ? nullptr : address.c_str(), service.c_str(), &hints, &resolved);
  if (lookup != 0 || resolved == nullptr) {
    throw EpochError(ErrorCode::ListenFailed, "could not resolve bind address '" + address + "'");
  }
  struct ResolvedGuard {
    addrinfo* value;
    ~ResolvedGuard() { ::freeaddrinfo(value); }
  } guard{resolved};

  NativeSocket bound = kInvalidSocket;
  for (addrinfo* candidate = resolved; candidate != nullptr; candidate = candidate->ai_next) {
    const NativeSocket created = ::socket(candidate->ai_family, candidate->ai_socktype, candidate->ai_protocol);
    if (created == kInvalidSocket) {
      continue;
    }
    keep_from_children(created);
#if defined(_WIN32)
    // The authority holds an exclusive writer lock on the store, but two
    // runtimes must still never share a listening port.
    BOOL exclusive = TRUE;
    ::setsockopt(created, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive),
                 sizeof(exclusive));
#else
    int reuse = 1;
    ::setsockopt(created, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#endif
    if (::bind(created, candidate->ai_addr, static_cast<socklen_t>(candidate->ai_addrlen)) == 0 &&
        ::listen(created, backlog) == 0) {
      bound = created;
      break;
    }
    close_native(static_cast<std::intptr_t>(created));
  }

  if (bound == kInvalidSocket) {
    throw EpochError(ErrorCode::ListenFailed, "could not bind " + address + ":" + service);
  }
  handle_ = static_cast<std::intptr_t>(bound);
  // A connection can vanish between the wait and the accept; the accept must not
  // block on the next one then.
  set_blocking(bound, false);

  sockaddr_storage local{};
#if defined(_WIN32)
  int local_length = sizeof(local);
#else
  socklen_t local_length = sizeof(local);
#endif
  if (::getsockname(bound, reinterpret_cast<sockaddr*>(&local), &local_length) == 0) {
    if (local.ss_family == AF_INET) {
      bound_port_ = ntohs(reinterpret_cast<sockaddr_in*>(&local)->sin_port);
    } else if (local.ss_family == AF_INET6) {
      bound_port_ = ntohs(reinterpret_cast<sockaddr_in6*>(&local)->sin6_port);
    }
  }
}

Socket Listener::accept_one(std::uint32_t wait_milliseconds) {
  if (!valid()) {
    return Socket{};
  }

  const auto descriptor = static_cast<NativeSocket>(handle_);
  if (!wait_ready(descriptor, false, wait_milliseconds)) {
    return Socket{};  // the budget expired
  }

  const NativeSocket accepted = ::accept(descriptor, nullptr, nullptr);
  if (accepted == kInvalidSocket) {
    const int error = last_socket_error();
#if defined(_WIN32)
    const bool vanished = would_block(error) || interrupted(error) || error == WSAECONNRESET;
#else
    const bool vanished = would_block(error) || interrupted(error) || error == ECONNABORTED;
#endif
    if (!vanished) {
      // Out of descriptors or memory: the connection stays pending and the
      // listener ready, so without a pause the caller would spin.
      pause_for(wait_milliseconds);
    }
    return Socket{};
  }
  keep_from_children(accepted);
  set_blocking(accepted, true);  // Windows hands the mode of the listener on
  return Socket(static_cast<std::intptr_t>(accepted));
}

void Listener::close() noexcept {
  if (valid()) {
    close_native(handle_);
    handle_ = -1;
  }
}

namespace {

[[nodiscard]] bool connect_native(NativeSocket socket, const sockaddr* address, std::size_t length) {
#if defined(_WIN32)
  return ::connect(socket, address, static_cast<int>(length)) == 0;
#else
  if (::connect(socket, address, static_cast<socklen_t>(length)) == 0) {
    return true;
  }
  if (errno != EINTR) {
    return false;
  }
  // An interrupted connect goes on in the background and must not be repeated.
  while (!wait_ready(socket, true, kStopCheckMilliseconds)) {
  }
  int error = 0;
  socklen_t size = sizeof(error);
  return ::getsockopt(socket, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && error == 0;
#endif
}

}  // namespace

Socket connect_to(const std::string& host, std::uint16_t port) {
  ensure_initialized();

  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;

  addrinfo* resolved = nullptr;
  const std::string service = std::to_string(port);
  const int lookup = ::getaddrinfo(host.c_str(), service.c_str(), &hints, &resolved);
  if (lookup != 0 || resolved == nullptr) {
    throw EpochError(ErrorCode::ConnectFailed, "could not resolve '" + host + ":" + service + "'");
  }
  struct ResolvedGuard {
    addrinfo* value;
    ~ResolvedGuard() { ::freeaddrinfo(value); }
  } guard{resolved};

  for (addrinfo* candidate = resolved; candidate != nullptr; candidate = candidate->ai_next) {
    const NativeSocket created = ::socket(candidate->ai_family, candidate->ai_socktype, candidate->ai_protocol);
    if (created == kInvalidSocket) {
      continue;
    }
    keep_from_children(created);
    if (connect_native(created, candidate->ai_addr, static_cast<std::size_t>(candidate->ai_addrlen))) {
      return Socket(static_cast<std::intptr_t>(created));
    }
    close_native(static_cast<std::intptr_t>(created));
  }

  throw EpochError(ErrorCode::ConnectFailed, "could not connect to '" + host + ":" + service + "'");
}

}  // namespace dccp::epoch::net
