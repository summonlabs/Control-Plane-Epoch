// Control Plane Epoch 1.0.0 - Summon Software Labs
// Internal blocking socket helpers with deterministic shutdown. Not installed.
//
// There is no per-request timeout anywhere in this repository: a request either
// completes or the peer closing the connection is observed as an explicit
// error. The accept loop and the sessions of the runtime use a short wait so that
// a stop request is observed promptly; that interval is shutdown responsiveness,
// not a request timeout.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace dccp::epoch::net {

/// Initializes the platform socket layer once per process.
void ensure_initialized();

/// RAII socket handle. Move-only; closing is idempotent.
class Socket {
 public:
  Socket() = default;
  explicit Socket(std::intptr_t handle) noexcept : handle_(handle) {}
  ~Socket();

  Socket(const Socket&) = delete;
  Socket& operator=(const Socket&) = delete;
  Socket(Socket&& other) noexcept;
  Socket& operator=(Socket&& other) noexcept;

  [[nodiscard]] bool valid() const noexcept;
  [[nodiscard]] std::intptr_t native() const noexcept { return handle_; }

  /// Closes the handle. Idempotent.
  void close() noexcept;

  /// Lets every later wait of this socket observe a stop request. A receive then
  /// raises EpochError(ServerStopping) once the flag is set and nothing more has
  /// arrived; a send gives up on a peer that has stopped reading. The flag must
  /// outlive the socket.
  void observe_stop(const std::atomic<bool>& stop);

  /// Waits until something can be read, which includes the peer's close. Returns
  /// false when the observed stop flag is set and nothing has arrived.
  [[nodiscard]] bool await_data();

  /// Tells the peer that nothing more follows, without closing the handle.
  void finish_sending() noexcept;

  /// Reads and drops what has arrived, without waiting. Returns true once the
  /// peer has closed. Closing a socket with unread bytes resets the connection,
  /// and a reset can take the last answer away from the peer.
  [[nodiscard]] bool drained() noexcept;

  void send_all(std::span<const std::byte> data);

  /// Reads exactly the requested number of bytes. Returns false when the peer
  /// closed cleanly before any byte of this read arrived. Raises EpochError on
  /// a truncated read or a genuine socket error.
  [[nodiscard]] bool recv_exact(std::span<std::byte> data);

 private:
  [[nodiscard]] bool stop_requested() const noexcept { return stop_ != nullptr && stop_->load(); }

  std::intptr_t handle_ = -1;
  const std::atomic<bool>* stop_ = nullptr;
};

/// Listening socket bound to an address and port.
class Listener {
 public:
  Listener() = default;
  ~Listener();

  Listener(const Listener&) = delete;
  Listener& operator=(const Listener&) = delete;

  /// Binds and starts listening. Raises EpochError(ListenFailed) on failure.
  /// Port 0 asks the operating system for an ephemeral port.
  void bind_and_listen(const std::string& address, std::uint16_t port, int backlog);

  /// Waits up to the supplied budget for an inbound connection. Returns an
  /// invalid socket when the budget expires, which lets the caller observe a
  /// stop request between waits.
  [[nodiscard]] Socket accept_one(std::uint32_t wait_milliseconds);

  void close() noexcept;

  [[nodiscard]] std::uint16_t bound_port() const noexcept { return bound_port_; }
  [[nodiscard]] bool valid() const noexcept { return handle_ != -1; }

 private:
  std::intptr_t handle_ = -1;
  std::uint16_t bound_port_ = 0;
};

/// Connects to host:port, blocking until the connection is established or the
/// operating system reports an error.
[[nodiscard]] Socket connect_to(const std::string& host, std::uint16_t port);

}  // namespace dccp::epoch::net
