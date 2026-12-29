// Control Plane Epoch 1.0.0 - Summon Software Labs
// Remote authority runtime.
//
// The runtime decodes a request, calls exactly the same authority method a local
// consumer would call, and encodes the outcome. It never bypasses an authority,
// generation, or integrity check, and it holds no authority state of its own.
#include "control_plane_epoch/server.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <exception>
#include <limits>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#include "control_plane_epoch/protocol.hpp"
#include "control_plane_epoch/version.hpp"

#include "socket.hpp"
#include "wire.hpp"

namespace dccp::epoch {
namespace {

/// Shutdown responsiveness interval for the accept loop. This is not a request
/// timeout: an accepted session is served with blocking I/O until it finishes or
/// the peer closes.
constexpr std::uint32_t kAcceptWaitMilliseconds = 50;

/// How often a stopping runtime looks whether the peers of its last answers have
/// read them and closed, before it closes the connections itself.
constexpr int kFarewellChecks = 100;
constexpr std::chrono::milliseconds kFarewellPause{10};

constexpr std::uint64_t kUnboundedRequests = std::numeric_limits<std::uint64_t>::max();

/// An answer could not be delivered. It is no EpochError, so that nobody answers
/// it with another frame on a stream that may have broken off inside one.
class AnswerLost : public std::exception {
 public:
  [[nodiscard]] const char* what() const noexcept override { return "the peer did not take its answer"; }
};

/// How much of the next request of a connection has arrived.
struct Arrival {
  bool pending = false;   // work that has not started; it is owed an answer
  bool complete = false;  // nothing of it is still under way
  std::uint64_t request_id = 0;
};

[[nodiscard]] Frame make_error_frame(std::uint64_t request_id, ErrorCode code, std::string detail) {
  detail::ErrorPayload payload;
  payload.code = code;
  payload.detail = std::move(detail);

  FrameHeader header;
  header.type = MessageType::ErrorResponse;
  header.request_id = request_id;
  detail::Payload encoded = detail::encode_error(payload);
  header.payload_length = static_cast<std::uint32_t>(encoded.size());
  header.payload_digest = sha256(std::span<const std::byte>(encoded));
  return Frame(header, std::move(encoded));
}

[[nodiscard]] Frame make_frame(MessageType type, std::uint64_t request_id, detail::Payload payload) {
  FrameHeader header;
  header.type = type;
  header.request_id = request_id;
  header.payload_length = static_cast<std::uint32_t>(payload.size());
  header.payload_digest = sha256(std::span<const std::byte>(payload));
  return Frame(header, std::move(payload));
}

}  // namespace

namespace detail {

class ServerCore {
 public:
  ServerCore(ControlPlaneEpochAuthority& authority, ServerOptions options)
      : authority_(&authority), options_(std::move(options)) {
    if (options_.workers == 0 || options_.workers > max_server_workers) {
      throw EpochError(ErrorCode::InvalidOption,
                       "worker count must be between 1 and " + std::to_string(max_server_workers));
    }
    if (options_.queue_depth == 0 || options_.queue_depth > max_server_queue_depth) {
      throw EpochError(ErrorCode::InvalidOption,
                       "queue depth must be between 1 and " + std::to_string(max_server_queue_depth));
    }
    if (options_.max_connections == 0 || options_.max_connections > max_server_connections) {
      throw EpochError(ErrorCode::InvalidOption,
                       "connection bound must be between 1 and " + std::to_string(max_server_connections));
    }
    if (options_.max_frame_payload_bytes == 0 || options_.max_frame_payload_bytes > max_frame_payload_bytes) {
      throw EpochError(ErrorCode::InvalidOption, "frame payload bound is outside its permitted range");
    }
    if (options_.max_requests_per_connection == 0 ||
        options_.max_requests_per_connection > max_requests_per_connection) {
      throw EpochError(ErrorCode::InvalidOption, "requests-per-connection bound must be between 1 and " +
                                                     std::to_string(max_requests_per_connection));
    }
    if (options_.bind_address.empty()) {
      // An empty address would mean every interface of the host.
      throw EpochError(ErrorCode::InvalidOption, "the bind address must not be empty");
    }
    listener_.bind_and_listen(options_.bind_address, options_.port, server_listen_backlog);
  }

  ~ServerCore() { stop(); }

  ServerCore(const ServerCore&) = delete;
  ServerCore& operator=(const ServerCore&) = delete;

  void start() {
    std::lock_guard<std::mutex> guard(lifecycle_mutex_);
    if (running_ || stopping_.load()) {
      return;
    }
    running_ = true;
    std::size_t started = 0;
    for (std::uint32_t index = 0; index < options_.workers; ++index) {
      if (add_worker()) {
        ++started;
      }
    }
    std::lock_guard<std::mutex> queue_guard(queue_mutex_);
    worker_count_ = started;
  }

  std::uint64_t accept_until(std::uint64_t max_requests) {
    start();
    std::uint64_t start_count = 0;
    {
      std::lock_guard<std::mutex> guard(requests_mutex_);
      if (stopping_.load()) {
        return 0;
      }
      start_count = requests_served_.load();
      const std::uint64_t limit = max_requests == 0 || max_requests > kUnboundedRequests - start_count
                                      ? kUnboundedRequests
                                      : start_count + max_requests;
      request_limit_ = acceptors_ == 0 ? limit : std::max(request_limit_, limit);
      ++acceptors_;
    }
    requests_changed_.notify_all();
    const AcceptorGuard leaving{*this};

    while (!stopping_.load()) {
      if (max_requests != 0 && (requests_served_.load() - start_count) >= max_requests) {
        return requests_served_.load() - start_count;
      }
      sweep_closing();
      net::Socket session = listener_.accept_one(kAcceptWaitMilliseconds);
      if (!session.valid()) {
        continue;
      }
      bool at_bound = false;
      {
        std::unique_lock<std::mutex> lock(queue_mutex_);
        queue_space_.wait(lock, [this] { return stopping_.load() || queue_.size() < options_.queue_depth; });
        // Every open connection counts, whether a worker has taken it yet or not.
        if (!stopping_.load() && serving_ + queue_.size() >= options_.max_connections) {
          at_bound = true;
        } else if (!stopping_.load()) {
          queue_.push_back(std::move(session));
          // A worker serves one connection until the peer closes it, and a
          // controller keeps its connection open. With only the configured
          // workers, that many connected controllers left every later connection
          // waiting for a handshake answer that never came. Each open connection
          // therefore gets a worker of its own, up to the connection bound.
          if (serving_ + queue_.size() > worker_count_ && add_worker()) {
            ++worker_count_;
          }
        }
      }
      if (at_bound) {
        // Bound reached: answer explicitly instead of accepting unbounded work.
        refuse(std::move(session), ErrorCode::ConnectionLimitReached, "the runtime is at its connection bound");
        continue;
      }
      if (session.valid()) {
        refuse(std::move(session), ErrorCode::ServerStopping, "the runtime is shutting down");
        break;
      }
      queue_ready_.notify_one();
    }

    // The requests under way are still served by this call.
    std::unique_lock<std::mutex> lock(requests_mutex_);
    requests_changed_.wait(lock, [this] { return requests_begun_ == requests_served_.load(); });
    return requests_served_.load() - start_count;
  }

  void stop() noexcept {
    // A second caller waits here until the first one has stopped the runtime.
    std::lock_guard<std::mutex> only(stop_mutex_);
    {
      std::lock_guard<std::mutex> guard(lifecycle_mutex_);
      stopping_.store(true);
    }

    // The acceptor and the workers test the stop flag under these mutexes before
    // they wait. Passing through each of them after the flag is set keeps the
    // notifications from falling between a thread's test and its wait, where
    // they were lost and the thread was joined forever.
    { std::lock_guard<std::mutex> guard(queue_mutex_); }
    queue_ready_.notify_all();
    queue_space_.notify_all();
    {
      // The listener is closed only when no accept loop uses it any more: a
      // closed handle can be given to another socket at once.
      std::unique_lock<std::mutex> lock(requests_mutex_);
      requests_changed_.notify_all();
      requests_changed_.wait(lock, [this] { return acceptors_ == 0; });
    }
    // Connections the platform has established and no accept loop has taken.
    for (int taken = 0; taken < server_listen_backlog; ++taken) {
      net::Socket waiting = listener_.accept_one(0);
      if (!waiting.valid()) {
        break;
      }
      refuse(std::move(waiting), ErrorCode::ServerStopping, "the runtime is shutting down");
    }
    listener_.close();

    // The sessions observe the stop flag themselves. No worker is added once it
    // is set, so this is every worker there is.
    std::vector<std::thread> workers;
    {
      std::lock_guard<std::mutex> guard(workers_mutex_);
      workers.swap(workers_);
    }
    for (std::thread& worker : workers) {
      if (worker.joinable()) {
        worker.join();
      }
    }
    for (int check = 0; check < kFarewellChecks && !sweep_closing(); ++check) {
      std::this_thread::sleep_for(kFarewellPause);
    }
    {
      std::lock_guard<std::mutex> guard(closing_mutex_);
      closing_.clear();
    }
    {
      std::lock_guard<std::mutex> guard(queue_mutex_);
      worker_count_ = 0;
    }
    running_ = false;
  }

  [[nodiscard]] bool running() const noexcept { return running_; }

  [[nodiscard]] std::uint16_t port() const noexcept { return listener_.bound_port(); }

  [[nodiscard]] std::string endpoint() const {
    return options_.bind_address + ":" + std::to_string(listener_.bound_port());
  }

  [[nodiscard]] ServerAccounting accounting() const {
    ServerAccounting snapshot;
    snapshot.active_connections_ = active_connections_.load();
    snapshot.sessions_accepted_ = sessions_accepted_.load();
    snapshot.sessions_closed_ = sessions_closed_.load();
    snapshot.requests_served_ = requests_served_.load();
    snapshot.requests_rejected_ = requests_rejected_.load();
    snapshot.bytes_received_ = bytes_received_.load();
    snapshot.bytes_sent_ = bytes_sent_.load();
    snapshot.workers_ = options_.workers;
    snapshot.stopping_ = stopping_.load();
    return snapshot;
  }

 private:
  /// Adds one worker unless the runtime is stopping or the platform refuses
  /// another thread. Returns whether a worker was added.
  [[nodiscard]] bool add_worker() {
    std::lock_guard<std::mutex> guard(workers_mutex_);
    if (stopping_.load()) {
      return false;
    }
    try {
      workers_.emplace_back([this] { worker_loop(); });
    } catch (const std::exception&) {
      return false;  // the connection waits for a worker that becomes free
    }
    return true;
  }

  void session_finished() {
    std::lock_guard<std::mutex> guard(queue_mutex_);
    --serving_;
  }

  struct ClosingConnection {
    net::Socket session;
    bool still_sending = false;  // the peer has more under way than has arrived
  };

  /// Ends the accept loop of one thread, however it leaves.
  struct AcceptorGuard {
    ServerCore& core;
    ~AcceptorGuard() {
      std::lock_guard<std::mutex> guard(core.requests_mutex_);
      --core.acceptors_;
      core.requests_changed_.notify_all();
    }
  };

  /// Takes one request into work. Waits while the bound of accept_until() is
  /// taken up by requests that are served or under way. Returns false when the
  /// runtime is stopping, in which case the request must not be started.
  [[nodiscard]] bool begin_request() {
    std::unique_lock<std::mutex> lock(requests_mutex_);
    requests_changed_.wait(lock, [this] { return stopping_.load() || requests_begun_ < request_limit_; });
    if (stopping_.load()) {
      return false;
    }
    ++requests_begun_;
    return true;
  }

  /// Counts a begun request as served, or takes it back when its answer could
  /// not be delivered.
  void end_request(bool served) {
    {
      std::lock_guard<std::mutex> guard(requests_mutex_);
      if (served) {
        requests_served_.fetch_add(1);
      } else {
        --requests_begun_;
      }
    }
    requests_changed_.notify_all();
  }

  /// Answers a connection that is not going to be served. The identifier 0 stands
  /// for the connection itself; no request carries it.
  void refuse(net::Socket session, ErrorCode code, const char* detail) noexcept {
    try {
      session.observe_stop(stopping_);
      send_frame(session, make_error_frame(0, code, detail));
      let_go(std::move(session), true);
    } catch (const std::exception&) {
      // The peer is already gone; nothing to do.
    }
  }

  /// Ends a connection whose peer still has an answer to read. The handle stays
  /// until the peer has closed: closing it with unread bytes resets the
  /// connection, and the peer loses the answer. The number of such handles is
  /// bounded, the oldest one is closed first.
  void let_go(net::Socket session, bool still_sending) {
    session.finish_sending();
    std::lock_guard<std::mutex> guard(closing_mutex_);
    if (closing_.size() >= static_cast<std::size_t>(server_listen_backlog)) {
      closing_.pop_front();
    }
    closing_.push_back(ClosingConnection{std::move(session), still_sending});
  }

  /// Closes the connections whose peers have closed, and for a stopping runtime
  /// those whose peers have nothing more under way. Returns true when none is
  /// left. Never waits.
  bool sweep_closing() noexcept {
    const bool stopping = stopping_.load();
    std::lock_guard<std::mutex> guard(closing_mutex_);
    std::erase_if(closing_, [stopping](ClosingConnection& connection) {
      return connection.session.drained() || (stopping && !connection.still_sending);
    });
    return closing_.empty();
  }

  void worker_loop() {
    while (true) {
      net::Socket session;
      {
        std::unique_lock<std::mutex> lock(queue_mutex_);
        queue_ready_.wait(lock, [this] { return stopping_.load() || !queue_.empty(); });
        if (queue_.empty()) {
          if (stopping_.load()) {
            return;
          }
          continue;
        }
        session = std::move(queue_.front());
        queue_.pop_front();
        ++serving_;
      }
      queue_space_.notify_one();

      if (stopping_.load()) {
        // Work that had not started when shutdown was requested is answered
        // explicitly and never applied.
        refuse(std::move(session), ErrorCode::ServerStopping, "the runtime is shutting down");
      } else {
        serve_session(std::move(session));
      }
      session_finished();
    }
  }

  void serve_session(net::Socket session) noexcept {
    active_connections_.fetch_add(1);
    sessions_accepted_.fetch_add(1);

    Arrival arrival;
    try {
      session.observe_stop(stopping_);
      bool answered = false;  // the runtime ends the connection behind an answer
      try {
        answered = serve_requests(session, arrival);
      } catch (const EpochError& error) {
        if (error.code() != ErrorCode::ServerStopping || !arrival.pending) {
          throw;
        }
        send_frame(session,
                   make_error_frame(arrival.request_id, ErrorCode::ServerStopping, "the runtime is shutting down"));
        answered = true;
      }
      if (answered) {
        let_go(std::move(session), !arrival.complete);
      }
    } catch (const EpochError& error) {
      // A failing session is closed; the runtime itself stays healthy.
      if (!stopping_.load() && error.code() != ErrorCode::SocketClosed &&
          error.code() != ErrorCode::FrameTruncated) {
        requests_rejected_.fetch_add(1);
      }
    } catch (const AnswerLost&) {
      // The peer is gone, or has stopped reading while the runtime stops.
    } catch (const std::exception&) {
      // Out of memory, for example. Whether the request was applied is unknown,
      // so the connection ends without an answer, and only this connection.
      requests_rejected_.fetch_add(1);
    }

    session.close();
    active_connections_.fetch_sub(1);
    sessions_closed_.fetch_add(1);
  }

  /// Serves one connection. Returns true when the runtime ends it behind an
  /// answer, false when the peer has closed it or nothing is owed to the peer.
  [[nodiscard]] bool serve_requests(net::Socket& session, Arrival& arrival) {
    bool handshaken = false;
    std::uint64_t served_here = 0;

    while (true) {
      // A connection without its handshake is work that has not started.
      arrival = Arrival{!handshaken, false, 0};
      if (!session.await_data()) {
        if (arrival.pending) {
          throw EpochError(ErrorCode::ServerStopping, "the runtime is shutting down");
        }
        return false;
      }
      arrival.pending = true;

      std::vector<std::byte> frame_bytes(frame_header_bytes);
      if (!session.recv_exact(std::span<std::byte>(frame_bytes))) {
        return false;  // clean close between frames
      }
      bytes_received_.fetch_add(frame_header_bytes);

      // The header is checked before a single payload byte is allocated or
      // waited for.
      const Result<FrameHeader> header =
          decode_frame_header(std::span<const std::byte>(frame_bytes), options_.max_frame_payload_bytes);
      if (!header.has_value()) {
        requests_rejected_.fetch_add(1);
        send_frame(session, make_error_frame(0, header.rejection().code(), header.rejection().detail()));
        return true;  // a framing failure means the stream can no longer be trusted
      }
      const std::uint64_t request_id = header.value().request_id;
      arrival.request_id = request_id;

      const std::size_t declared_length = header.value().payload_length;
      if (declared_length > 0) {
        frame_bytes.resize(frame_header_bytes + declared_length);
        if (!session.recv_exact(std::span<std::byte>(frame_bytes).subspan(frame_header_bytes))) {
          throw EpochError(ErrorCode::FrameTruncated, "the peer closed the connection inside a frame");
        }
        bytes_received_.fetch_add(declared_length);
      }
      arrival.complete = true;

      const Result<Frame> decoded =
          decode_frame(std::span<const std::byte>(frame_bytes), options_.max_frame_payload_bytes);
      if (!decoded.has_value()) {
        requests_rejected_.fetch_add(1);
        send_frame(session, make_error_frame(0, decoded.rejection().code(), decoded.rejection().detail()));
        return true;
      }

      const Frame& request = decoded.value();
      const bool hello = request.header().type == MessageType::HelloRequest;
      if (!hello && !handshaken) {
        requests_rejected_.fetch_add(1);
        send_frame(session, make_error_frame(request_id, ErrorCode::HandshakeRequired,
                                             "a handshake must complete before other requests"));
        return true;
      }

      if (!begin_request()) {
        throw EpochError(ErrorCode::ServerStopping, "the runtime is shutting down");
      }
      arrival.pending = false;
      bool keep = false;
      try {
        keep = hello ? handle_hello(session, request) : handle_request(session, request);
      } catch (...) {
        end_request(false);
        throw;
      }
      end_request(true);
      handshaken = handshaken || (hello && keep);
      ++served_here;
      if (!keep || served_here >= options_.max_requests_per_connection) {
        return true;  // bounded per-session work; the client reconnects
      }
    }
  }

  /// Returns false when the session must be closed.
  [[nodiscard]] bool handle_hello(net::Socket& session, const Frame& request) {
    const std::uint64_t request_id = request.header().request_id;
    detail::HelloResponsePayload response;
    try {
      const detail::HelloPayload hello = detail::decode_hello_request(request.payload());
      if (hello.protocol_version != static_cast<std::uint16_t>(protocol_version)) {
        send_frame(session, make_error_frame(request_id, ErrorCode::ProtocolVersionUnsupported,
                                             "protocol version " + std::to_string(hello.protocol_version) +
                                                 " is not supported"));
        return false;
      }

      response.protocol_version = static_cast<std::uint16_t>(protocol_version);
      response.max_frame_payload_bytes = static_cast<std::uint16_t>(options_.max_frame_payload_bytes);
      if (authority_->initialized()) {
        const AuthorityStatus status = authority_->status();
        response.initialized = true;
        response.domain = status.domain().str();
        response.domain_instance = status.domain_instance().value();
        response.epoch = status.epoch().value();
        response.generation = status.durable_generation().value();
      }
    } catch (const EpochError& error) {
      requests_rejected_.fetch_add(1);
      send_frame(session, make_error_frame(request_id, error.code(), error.explanation().detail()));
      return false;
    }
    send_frame(session, make_frame(MessageType::HelloResponse, request_id, detail::encode_hello_response(response)));
    return true;
  }

  /// Returns false when the session must be closed.
  [[nodiscard]] bool handle_request(net::Socket& session, const Frame& request) {
    const std::uint64_t request_id = request.header().request_id;
    try {
      switch (request.header().type) {
        case MessageType::StatusRequest: {
          if (!request.payload().empty()) {
            return reject_and_keep(session, request_id, ErrorCode::MalformedPayload,
                                   "a status request carries no payload");
          }
          if (!authority_->initialized()) {
            return reject_and_keep(session, request_id, ErrorCode::StoreNotInitialized,
                                   "the authority domain has not been initialized yet");
          }
          const AuthorityStatus status = authority_->status();
          detail::StatusPayload payload;
          payload.domain = status.domain().str();
          payload.domain_instance = status.domain_instance().value();
          payload.epoch = status.epoch().value();
          payload.generation = status.durable_generation().value();
          payload.authority_root = status.authority_root().str();
          payload.controller_count = status.controller_count();
          payload.live_grant_count = status.live_grant_count();
          payload.mutation_grant_count = status.mutation_grant_count();
          payload.observation_grant_count = status.observation_grant_count();
          for (const ScopeName& scope : status.declared_scopes()) {
            payload.declared_scopes.push_back(scope.str());
          }
          payload.transition_count = status.transition_count();
          payload.revocation_count = status.revocation_count();
          payload.idempotency_record_count = status.idempotency_record_count();
          payload.snapshot_digest = status.snapshot_digest();
          payload.transition_chain_head = status.transition_chain_head();
          payload.recovery_outcome = status.recovery_outcome();
          payload.open_mode = status.open_mode();
          send_frame(session, make_frame(MessageType::StatusResponse, request_id, detail::encode_status(payload)));
          return true;
        }
        case MessageType::RegisterControllerRequest: {
          const RegisterControllerRequest command = detail::decode_register_request(request.payload());
          Result<ControllerRegistration> result = authority_->register_controller(command);
          if (!result.has_value()) {
            return reject_and_keep(session, request_id, result.rejection().code(), result.rejection().detail());
          }
          send_frame(session, make_frame(MessageType::RegisterControllerResponse, request_id,
                                         detail::encode_register_response(result.value())));
          return true;
        }
        case MessageType::AcquireAuthorityRequest: {
          const AcquireAuthorityRequest command = detail::decode_acquire_request(request.payload());
          Result<AuthorityGrantView> result = authority_->acquire_authority(command);
          if (!result.has_value()) {
            return reject_and_keep(session, request_id, result.rejection().code(), result.rejection().detail());
          }
          const GrantData grant = detail::to_data(result.value().record());
          send_frame(session, make_frame(MessageType::AcquireAuthorityResponse, request_id,
                                         detail::encode_acquire_response(grant)));
          return true;
        }
        case MessageType::ValidateMutationRequest:
        case MessageType::ValidateObservationRequest: {
          const detail::ValidateRequestPayload payload = detail::decode_validate_request(request.payload());
          Result<ScopeName> scope = ScopeName::parse(payload.scope, "scope name");
          if (!scope.has_value()) {
            return reject_and_keep(session, request_id, scope.rejection().code(), scope.rejection().detail());
          }
          detail::ValidationPayload outcome;
          if (request.header().type == MessageType::ValidateMutationRequest) {
            Result<MutationAuthority> token = MutationAuthority::parse(payload.token);
            if (!token.has_value()) {
              outcome.accepted = false;
              outcome.code = token.rejection().code();
              outcome.detail = token.rejection().detail();
            } else {
              const ValidationOutcome validation = authority_->validate_mutation(token.value(), scope.value());
              outcome.accepted = validation.accepted();
              if (!validation.accepted()) {
                outcome.code = validation.rejection()->code();
                outcome.detail = validation.rejection()->detail();
              }
            }
          } else {
            Result<ObservationAuthority> token = ObservationAuthority::parse(payload.token);
            if (!token.has_value()) {
              outcome.accepted = false;
              outcome.code = token.rejection().code();
              outcome.detail = token.rejection().detail();
            } else {
              const ValidationOutcome validation = authority_->validate_observation(token.value(), scope.value());
              outcome.accepted = validation.accepted();
              if (!validation.accepted()) {
                outcome.code = validation.rejection()->code();
                outcome.detail = validation.rejection()->detail();
              }
            }
          }
          const MessageType response_type = request.header().type == MessageType::ValidateMutationRequest
                                                ? MessageType::ValidateMutationResponse
                                                : MessageType::ValidateObservationResponse;
          send_frame(session, make_frame(response_type, request_id, detail::encode_validation(outcome)));
          return true;
        }
        case MessageType::AdvanceEpochRequest: {
          const AdvanceEpochRequest command = detail::decode_advance_request(request.payload());
          Result<EpochTransitionRecord> result = authority_->advance_epoch(command);
          if (!result.has_value()) {
            return reject_and_keep(session, request_id, result.rejection().code(), result.rejection().detail());
          }
          send_frame(session, make_frame(MessageType::AdvanceEpochResponse, request_id,
                                         detail::encode_transition_response(detail::to_data(result.value()))));
          return true;
        }
        case MessageType::RevokeRequest: {
          const RevokeAuthorityRequest command = detail::decode_revoke_request(request.payload());
          Result<RevocationRecord> result = authority_->revoke_authority(command);
          if (!result.has_value()) {
            return reject_and_keep(session, request_id, result.rejection().code(), result.rejection().detail());
          }
          send_frame(session, make_frame(MessageType::RevokeResponse, request_id,
                                         detail::encode_revocation_response(detail::to_data(result.value()))));
          return true;
        }
        case MessageType::QualifyRecoveredStateRequest: {
          const RecoveredStateClaim claim = detail::decode_qualify_request(request.payload());
          Result<RecoveryQualification> result = authority_->qualify_recovered_state(claim);
          if (!result.has_value()) {
            return reject_and_keep(session, request_id, result.rejection().code(), result.rejection().detail());
          }
          detail::QualificationPayload payload;
          payload.verdict = result.value().verdict();
          payload.code = result.value().code();
          payload.detail = result.value().explanation().detail();
          if (result.value().matching_grant().has_value()) {
            payload.matching_grant = result.value().matching_grant()->value();
          }
          payload.requires_revalidation = result.value().requires_revalidation();
          send_frame(session, make_frame(MessageType::QualifyRecoveredStateResponse, request_id,
                                         detail::encode_qualification(payload)));
          return true;
        }
        case MessageType::HistoryRequest: {
          const detail::HistoryRequestPayload query = detail::decode_history_request(request.payload());
          HistoryQuery command;
          if (query.from_sequence.has_value()) {
            command.from_sequence = TransitionSequence::from_trusted(*query.from_sequence);
          }
          command.limit = static_cast<std::size_t>(query.limit);
          Result<EpochHistoryPage> page = authority_->history(command);
          if (!page.has_value()) {
            return reject_and_keep(session, request_id, page.rejection().code(), page.rejection().detail());
          }
          detail::HistoryResponsePayload payload;
          payload.page.total_count = page.value().total_count();
          payload.page.first_retained = page.value().first_retained_sequence();
          payload.page.trimmed_count = page.value().trimmed_count();
          payload.page.anchor = page.value().history_anchor();
          payload.page.chain_head = page.value().chain_head();
          for (const EpochTransitionRecord& record : page.value().records()) {
            payload.records.push_back(detail::to_data(record));
          }
          send_frame(session, make_frame(MessageType::HistoryResponse, request_id,
                                         detail::encode_history_response(payload)));
          return true;
        }
        case MessageType::RevocationsRequest: {
          const detail::RevocationsRequestPayload query = detail::decode_revocations_request(request.payload());
          RevocationQuery command;
          if (query.from_sequence.has_value()) {
            command.from_sequence = RevocationSequence::from_trusted(*query.from_sequence);
          }
          command.limit = static_cast<std::size_t>(query.limit);
          Result<RevocationPage> page = authority_->revocations(command);
          if (!page.has_value()) {
            return reject_and_keep(session, request_id, page.rejection().code(), page.rejection().detail());
          }
          detail::RevocationsResponsePayload payload;
          payload.page.total_count = page.value().total_count();
          payload.page.first_retained = page.value().first_retained_sequence();
          payload.page.trimmed_count = page.value().trimmed_count();
          payload.page.anchor = page.value().chain_head();
          payload.page.chain_head = page.value().chain_head();
          for (const RevocationRecord& record : page.value().records()) {
            payload.records.push_back(detail::to_data(record));
          }
          send_frame(session, make_frame(MessageType::RevocationsResponse, request_id,
                                         detail::encode_revocations_response(payload)));
          return true;
        }
        case MessageType::ControllersRequest: {
          const detail::ControllersRequestPayload query = detail::decode_controllers_request(request.payload());
          ControllerQuery command;
          if (query.from_controller.has_value()) {
            Result<ControllerId> cursor = ControllerId::parse(*query.from_controller, "controller cursor");
            if (!cursor.has_value()) {
              return reject_and_keep(session, request_id, cursor.rejection().code(), cursor.rejection().detail());
            }
            command.from_controller = cursor.move_value();
          }
          command.limit = static_cast<std::size_t>(query.limit);
          Result<ControllerPage> page = authority_->controllers(command);
          if (!page.has_value()) {
            return reject_and_keep(session, request_id, page.rejection().code(), page.rejection().detail());
          }
          detail::ControllersResponsePayload payload;
          payload.total_count = page.value().total_count();
          for (const ControllerRecord& record : page.value().records()) {
            payload.records.push_back(detail::to_data(record));
          }
          send_frame(session, make_frame(MessageType::ControllersResponse, request_id,
                                         detail::encode_controllers_response(payload)));
          return true;
        }
        case MessageType::GrantsRequest: {
          const detail::GrantsRequestPayload query = detail::decode_grants_request(request.payload());
          GrantQuery command;
          if (query.from_grant.has_value()) {
            command.from_grant = GrantId::from_trusted(*query.from_grant);
          }
          command.limit = static_cast<std::size_t>(query.limit);
          Result<GrantPage> page = authority_->grants(command);
          if (!page.has_value()) {
            return reject_and_keep(session, request_id, page.rejection().code(), page.rejection().detail());
          }
          detail::GrantsResponsePayload payload;
          payload.total_count = page.value().total_count();
          payload.epoch = page.value().epoch().value();
          for (const AuthorityGrantRecord& record : page.value().records()) {
            payload.records.push_back(detail::to_data(record));
          }
          send_frame(session, make_frame(MessageType::GrantsResponse, request_id,
                                         detail::encode_grants_response(payload)));
          return true;
        }
        case MessageType::HelloRequest:
          return reject_and_keep(session, request_id, ErrorCode::HandshakeRejected,
                                 "the handshake already completed on this connection");
        default:
          return reject_and_keep(session, request_id, ErrorCode::MessageTypeUnknown,
                                 "the runtime cannot answer this message type");
      }
    } catch (const EpochError& error) {
      requests_rejected_.fetch_add(1);
      send_frame(session, make_error_frame(request_id, error.code(), error.explanation().detail()));
      return true;  // the frame was well formed; the session stays usable
    }
  }

  [[nodiscard]] bool reject_and_keep(net::Socket& session, std::uint64_t request_id, ErrorCode code,
                                     std::string detail) {
    requests_rejected_.fetch_add(1);
    send_frame(session, make_error_frame(request_id, code, std::move(detail)));
    return true;
  }

  /// The configured bound holds for what a query returns. An error, and the
  /// outcome of a command that is already applied, always reach the peer: a
  /// refusal in their place would deny what has happened.
  [[nodiscard]] std::size_t answer_bound(MessageType type) const noexcept {
    switch (type) {
      case MessageType::ErrorResponse:
      case MessageType::RegisterControllerResponse:
      case MessageType::AcquireAuthorityResponse:
      case MessageType::AdvanceEpochResponse:
      case MessageType::RevokeResponse:
        return max_frame_payload_bytes;
      default:
        return options_.max_frame_payload_bytes;
    }
  }

  void send_frame(net::Socket& session, const Frame& frame) {
    std::vector<std::byte> bytes;
    const Status encoded = encode_frame(frame, bytes, answer_bound(frame.header().type));
    if (!encoded.has_value()) {
      throw EpochError(encoded.rejection());
    }
    try {
      session.send_all(std::span<const std::byte>(bytes));
    } catch (const EpochError&) {
      throw AnswerLost{};
    }
    bytes_sent_.fetch_add(bytes.size());
  }

  ControlPlaneEpochAuthority* authority_ = nullptr;
  ServerOptions options_;
  net::Listener listener_;

  /// Held by stop() until the runtime has stopped.
  std::mutex stop_mutex_;
  std::mutex lifecycle_mutex_;
  /// Set once and never taken back: a stopped runtime has no listener any more.
  std::atomic<bool> stopping_{false};
  std::atomic<bool> running_{false};

  std::mutex queue_mutex_;
  std::condition_variable queue_ready_;
  std::condition_variable queue_space_;
  std::deque<net::Socket> queue_;

  /// Connections that have their last answer and wait for the peer to close.
  std::mutex closing_mutex_;
  std::deque<ClosingConnection> closing_;

  /// Guards the request bound of accept_until() and the number of accept loops.
  std::mutex requests_mutex_;
  std::condition_variable requests_changed_;
  std::uint64_t requests_begun_ = 0;
  std::uint64_t request_limit_ = kUnboundedRequests;
  std::size_t acceptors_ = 0;

  /// Guards workers_. Taken after queue_mutex_ when both are held.
  std::mutex workers_mutex_;
  std::vector<std::thread> workers_;
  /// Workers started and connections a worker is serving; guarded by queue_mutex_.
  std::size_t worker_count_ = 0;
  std::size_t serving_ = 0;

  std::atomic<std::uint64_t> active_connections_{0};
  std::atomic<std::uint64_t> sessions_accepted_{0};
  std::atomic<std::uint64_t> sessions_closed_{0};
  std::atomic<std::uint64_t> requests_served_{0};
  std::atomic<std::uint64_t> requests_rejected_{0};
  std::atomic<std::uint64_t> bytes_received_{0};
  std::atomic<std::uint64_t> bytes_sent_{0};
};

}  // namespace detail

EpochAuthorityServer::EpochAuthorityServer(ControlPlaneEpochAuthority& authority, ServerOptions options)
    : core_(std::make_unique<detail::ServerCore>(authority, std::move(options))) {}

EpochAuthorityServer::~EpochAuthorityServer() = default;

std::uint16_t EpochAuthorityServer::port() const noexcept { return core_->port(); }

std::string EpochAuthorityServer::endpoint() const { return core_->endpoint(); }

void EpochAuthorityServer::start() { core_->start(); }

std::uint64_t EpochAuthorityServer::accept_until(std::uint64_t max_requests) {
  return core_->accept_until(max_requests);
}

void EpochAuthorityServer::stop() noexcept { core_->stop(); }

bool EpochAuthorityServer::running() const noexcept { return core_->running(); }

ServerAccounting EpochAuthorityServer::accounting() const { return core_->accounting(); }

std::string ServerAccounting::to_string() const {
  std::string text;
  text += "active_connections=" + std::to_string(active_connections_);
  text += " sessions_accepted=" + std::to_string(sessions_accepted_);
  text += " sessions_closed=" + std::to_string(sessions_closed_);
  text += " requests_served=" + std::to_string(requests_served_);
  text += " requests_rejected=" + std::to_string(requests_rejected_);
  text += " bytes_received=" + std::to_string(bytes_received_);
  text += " bytes_sent=" + std::to_string(bytes_sent_);
  text += " workers=" + std::to_string(workers_);
  text += " stopping=";
  text += stopping_ ? "yes" : "no";
  return text;
}

}  // namespace dccp::epoch


