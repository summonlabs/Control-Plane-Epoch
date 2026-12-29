// Control Plane Epoch 1.0.0 - Summon Software Labs
// The authority runtime against README section 8: bounds, exact counts and shutdown.
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "control_plane_epoch/control_plane_epoch.hpp"
#include "socket.hpp"
#include "wire.hpp"

#include "test_harness.hpp"
#include "test_support.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <csignal>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

std::atomic<std::size_t> g_refused_allocation{0};

}  // namespace

// Allocations of one unusual size can be refused, in whichever thread asks for it.
// Not inlined for GCC, which would then see free() on memory from operator new.
#if defined(__GNUC__)
#define CPE_NOT_INLINED __attribute__((noinline))
#else
#define CPE_NOT_INLINED
#endif
CPE_NOT_INLINED void* operator new(std::size_t size) {
  // A container may ask for a few bytes more than its content needs.
  const std::size_t refused = g_refused_allocation.load();
  if (refused != 0 && size >= refused && size < refused + 64) {
    throw std::bad_alloc();
  }
  if (void* memory = std::malloc(size == 0 ? 1 : size)) {
    return memory;
  }
  throw std::bad_alloc();
}
CPE_NOT_INLINED void operator delete(void* memory) noexcept { std::free(memory); }
CPE_NOT_INLINED void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }

namespace {

using dccp::epoch::ClientOptions;
using dccp::epoch::ControlPlaneEpochAuthority;
using dccp::epoch::EpochAuthorityClient;
using dccp::epoch::EpochAuthorityServer;
using dccp::epoch::EpochError;
using dccp::epoch::ErrorCode;
using dccp::epoch::Frame;
using dccp::epoch::FrameHeader;
using dccp::epoch::MessageType;
using dccp::epoch::ServerOptions;
namespace net = dccp::epoch::net;
namespace wire = dccp::epoch::detail;

using Bytes = std::vector<std::byte>;

/// One runtime with its accept loop on a thread of its own.
class Runtime {
 public:
  explicit Runtime(ControlPlaneEpochAuthority& authority, ServerOptions options = ServerOptions{})
      : server_(authority, std::move(options)) {
    server_.start();
    acceptor_ = std::thread([this] { served_ = server_.accept_until(0); });
  }
  ~Runtime() { (void)stop(); }
  Runtime(const Runtime&) = delete;
  Runtime& operator=(const Runtime&) = delete;

  /// Stops the runtime and returns what its accept loop reported.
  std::uint64_t stop() {
    server_.stop();
    if (acceptor_.joinable()) {
      acceptor_.join();
    }
    return served_;
  }
  [[nodiscard]] EpochAuthorityServer& server() { return server_; }
  [[nodiscard]] ClientOptions client() const {
    ClientOptions options;
    options.port = server_.port();
    return options;
  }

 private:
  EpochAuthorityServer server_;
  std::uint64_t served_ = 0;
  std::thread acceptor_;
};

template <class Condition>
void wait_until(Condition condition) {
  while (!condition()) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
}

[[nodiscard]] Bytes frame_bytes(MessageType type, std::uint64_t request_id, const Bytes& payload = {}) {
  FrameHeader header;
  header.type = type;
  header.request_id = request_id;
  header.payload_length = static_cast<std::uint32_t>(payload.size());
  header.payload_digest = dccp::epoch::sha256(std::span<const std::byte>(payload));
  Bytes bytes;
  if (!dccp::epoch::encode_frame(Frame(header, payload), bytes).has_value()) {
    throw cpe_test::Failure("a test frame could not be encoded");
  }
  return bytes;
}

[[nodiscard]] Bytes hello_bytes(std::uint64_t request_id = 1) {
  wire::HelloPayload hello;
  hello.protocol_version = static_cast<std::uint16_t>(dccp::epoch::protocol_version);
  return frame_bytes(MessageType::HelloRequest, request_id, wire::encode_hello_request(hello));
}

void append(Bytes& target, const Bytes& more) { target.insert(target.end(), more.begin(), more.end()); }

/// The next frame of a connection, or nothing once the peer has closed it.
[[nodiscard]] std::optional<Frame> next_frame(net::Socket& socket) {
  Bytes bytes(dccp::epoch::frame_header_bytes);
  if (!socket.recv_exact(std::span<std::byte>(bytes))) {
    return std::nullopt;
  }
  std::size_t length = 0;
  for (std::size_t index = 0; index < 4; ++index) {
    length |= static_cast<std::size_t>(std::to_integer<unsigned>(bytes[20 + index])) << (8 * index);
  }
  bytes.resize(dccp::epoch::frame_header_bytes + length);
  if (length > 0 && !socket.recv_exact(std::span<std::byte>(bytes).subspan(dccp::epoch::frame_header_bytes))) {
    throw cpe_test::Failure("the connection ended inside a frame");
  }
  auto decoded = dccp::epoch::decode_frame(std::span<const std::byte>(bytes));
  if (!decoded.has_value()) {
    throw cpe_test::Failure("undecodable frame: " + decoded.rejection().to_string());
  }
  return decoded.move_value();
}

/// The token of the error a frame carries, or the token of its type.
[[nodiscard]] std::string answer_of(const std::optional<Frame>& frame) {
  if (!frame.has_value()) {
    return "closed";
  }
  if (frame->header().type != MessageType::ErrorResponse) {
    return std::string(dccp::epoch::message_type_token(frame->header().type));
  }
  return std::string(dccp::epoch::error_token(wire::decode_error(frame->payload()).code));
}

/// Reads one answer; a broken connection is reported by its error token.
[[nodiscard]] std::string read_answer(net::Socket& socket) {
  try {
    return answer_of(next_frame(socket));
  } catch (const EpochError& error) {
    return std::string(error.explanation().token());
  }
}

/// What the constructor of a client reports.
[[nodiscard]] std::string connect_outcome(const ClientOptions& options) {
  try {
    EpochAuthorityClient client(options);
    return "connected";
  } catch (const EpochError& error) {
    return std::string(error.explanation().token());
  }
}

/// Controllers that register again and again until the runtime ends their
/// connection. Every answer they receive is counted.
class RegistrationLoad {
 public:
  RegistrationLoad(const ClientOptions& options, std::size_t controllers) : answered_(controllers) {
    for (std::size_t index = 0; index < controllers; ++index) {
      threads_.emplace_back([this, options, index] {
        try {
          EpochAuthorityClient client(options);
          while (true) {
            dccp::epoch::RegisterControllerRequest request;
            request.controller = cpe_test::controller_id(name(index));
            request.provenance = cpe_test::provenance_input(name(index));
            if (!client.register_controller(std::move(request)).has_value()) {
              return;
            }
            answered_[index].fetch_add(1);
            total_.fetch_add(1);
          }
        } catch (const std::exception&) {
          // The runtime has ended the connection.
        }
      });
    }
  }
  ~RegistrationLoad() { join(); }
  RegistrationLoad(const RegistrationLoad&) = delete;
  RegistrationLoad& operator=(const RegistrationLoad&) = delete;

  void join() {
    for (std::thread& thread : threads_) {
      if (thread.joinable()) {
        thread.join();
      }
    }
  }
  [[nodiscard]] static std::string name(std::size_t index) { return "controller-" + std::to_string(index); }
  [[nodiscard]] std::uint64_t answered(std::size_t index) const { return answered_[index].load(); }
  [[nodiscard]] std::uint64_t total() const { return total_.load(); }

 private:
  std::vector<std::atomic<std::uint64_t>> answered_;
  std::atomic<std::uint64_t> total_{0};
  std::vector<std::thread> threads_;
};

constexpr std::size_t kControllers = 8;

}  // namespace

CPE_TEST(contract_server, a_refused_connection_learns_that_the_bound_is_reached) {
  cpe_test::TestAuthority store;
  ServerOptions options;
  options.workers = 1;
  options.max_connections = 1;
  Runtime runtime(store.authority(), options);
  EpochAuthorityClient first(runtime.client());
  for (int attempt = 0; attempt < 20; ++attempt) {
    CPE_REQUIRE_EQ(connect_outcome(runtime.client()), std::string("limit.connection_count"));
  }
  CPE_REQUIRE(first.status().has_value());
  first.close();
  wait_until([&] { return runtime.server().accounting().active_connections() == 0; });
  wait_until([&] { return connect_outcome(runtime.client()) == "connected"; });
}

CPE_TEST(contract_server, a_connection_nobody_has_accepted_is_answered_at_shutdown) {
  cpe_test::TestAuthority store;
  EpochAuthorityServer server(store.authority(), ServerOptions{});
  server.start();
  net::Socket peer = net::connect_to("127.0.0.1", server.port());
  peer.send_all(hello_bytes());
  std::thread stopper([&server] { server.stop(); });
  const std::string answer = read_answer(peer);
  const std::string after = read_answer(peer);
  peer.close();
  stopper.join();
  CPE_REQUIRE_EQ(answer, std::string("server.stopping"));
  CPE_REQUIRE_EQ(after, std::string("closed"));
}

CPE_TEST(contract_server, a_request_that_has_half_arrived_is_answered_at_shutdown) {
  cpe_test::TestAuthority store;
  Runtime runtime(store.authority());
  net::Socket peer = net::connect_to("127.0.0.1", runtime.server().port());
  const Bytes hello = hello_bytes();
  peer.send_all(hello);
  CPE_REQUIRE_EQ(read_answer(peer), std::string("hello_response"));

  dccp::epoch::RegisterControllerRequest request;
  request.controller = cpe_test::controller_id("late");
  request.provenance = cpe_test::provenance_input("late");
  Bytes half = frame_bytes(MessageType::RegisterControllerRequest, 7, wire::encode_register_request(request));
  half.resize(half.size() - 5);
  peer.send_all(half);
  wait_until([&] {
    return runtime.server().accounting().bytes_received() >= hello.size() + dccp::epoch::frame_header_bytes;
  });

  std::thread stopper([&runtime] { (void)runtime.stop(); });
  std::optional<Frame> answer;
  std::string failure;
  try {
    answer = next_frame(peer);
  } catch (const std::exception& error) {
    failure = error.what();
  }
  peer.close();
  stopper.join();
  CPE_REQUIRE_MSG(failure.empty(), failure);
  CPE_REQUIRE_EQ(answer_of(answer), std::string("server.stopping"));
  CPE_REQUIRE_EQ(answer->header().request_id, std::uint64_t{7});
  CPE_REQUIRE(!store.authority().controller_record(cpe_test::controller_id("late")).has_value());
}

CPE_TEST(contract_server, every_registration_committed_before_shutdown_is_answered) {
  cpe_test::TestAuthority store;
  Runtime runtime(store.authority());
  RegistrationLoad load(runtime.client(), kControllers);
  wait_until([&] { return load.total() >= 40; });
  (void)runtime.stop();
  load.join();
  std::string lost;
  for (std::size_t index = 0; index < kControllers; ++index) {
    const auto record = store.authority().controller_record(cpe_test::controller_id(load.name(index)));
    const std::uint64_t committed = record.has_value() ? record.value().incarnation_number().value() : 0;
    if (committed != load.answered(index)) {
      lost += load.name(index) + " committed=" + std::to_string(committed) +
              " answered=" + std::to_string(load.answered(index)) + ' ';
    }
  }
  CPE_REQUIRE_MSG(lost.empty(), lost);
}

CPE_TEST(contract_server, the_accept_loop_reports_every_request_of_its_run) {
  cpe_test::TestAuthority store;
  Runtime runtime(store.authority());
  RegistrationLoad load(runtime.client(), kControllers);
  wait_until([&] { return load.total() >= 24; });
  const std::uint64_t reported = runtime.stop();
  load.join();
  CPE_REQUIRE_EQ(reported, runtime.server().accounting().requests_served());
}

CPE_TEST(contract_server, both_callers_of_stop_return_only_when_the_runtime_has_stopped) {
  cpe_test::TestAuthority store;
  for (int round = 0; round < 3; ++round) {
    Runtime runtime(store.authority());
    RegistrationLoad load(runtime.client(), kControllers);
    wait_until([&] { return load.total() >= 10; });
    std::atomic<int> ready{0};
    std::uint64_t active[2] = {99, 99};
    bool running[2] = {true, true};
    std::vector<std::thread> callers;
    for (std::size_t index = 0; index < 2; ++index) {
      callers.emplace_back([&, index] {
        ready.fetch_add(1);
        while (ready.load() < 2) {
        }
        runtime.server().stop();
        active[index] = runtime.server().accounting().active_connections();
        running[index] = runtime.server().running();
      });
    }
    for (std::thread& caller : callers) {
      caller.join();
    }
    load.join();
    CPE_REQUIRE_EQ(active[0], std::uint64_t{0});
    CPE_REQUIRE_EQ(active[1], std::uint64_t{0});
    CPE_REQUIRE(!running[0] && !running[1]);
  }
}

CPE_TEST(contract_server, an_accept_loop_begun_after_stop_returns) {
  cpe_test::TestAuthority store;
  EpochAuthorityServer server(store.authority(), ServerOptions{});
  server.start();
  CPE_REQUIRE(server.running());
  server.stop();
  server.stop();
  CPE_REQUIRE_EQ(server.accept_until(0), std::uint64_t{0});
  CPE_REQUIRE(!server.running());
}

CPE_TEST(contract_server, a_runtime_stopped_before_its_start_stays_stopped) {
  cpe_test::TestAuthority store;
  EpochAuthorityServer server(store.authority(), ServerOptions{});
  server.stop();
  server.start();
  CPE_REQUIRE(!server.running());
  CPE_REQUIRE_EQ(server.accept_until(1), std::uint64_t{0});
}

CPE_TEST(contract_server, the_accept_loop_serves_exactly_the_requested_number) {
  cpe_test::TestAuthority store;
  EpochAuthorityServer server(store.authority(), ServerOptions{});
  net::Socket peer = net::connect_to("127.0.0.1", server.port());
  Bytes requests = hello_bytes(1);
  for (std::uint64_t id = 2; id <= 10; ++id) {
    append(requests, frame_bytes(MessageType::StatusRequest, id));
  }
  peer.send_all(requests);
  CPE_REQUIRE_EQ(server.accept_until(3), std::uint64_t{3});
  CPE_REQUIRE_EQ(server.accept_until(2), std::uint64_t{2});
  CPE_REQUIRE_EQ(server.accounting().requests_served(), std::uint64_t{5});
  CPE_REQUIRE_EQ(read_answer(peer), std::string("hello_response"));
  for (int answer = 0; answer < 4; ++answer) {
    CPE_REQUIRE_EQ(read_answer(peer), std::string("status_response"));
  }
  server.stop();
  // The sixth request was waiting for its turn, so it is told about the shutdown.
  const std::optional<Frame> sixth = next_frame(peer);
  CPE_REQUIRE_EQ(answer_of(sixth), std::string("server.stopping"));
  CPE_REQUIRE_EQ(sixth->header().request_id, std::uint64_t{6});
  CPE_REQUIRE_EQ(read_answer(peer), std::string("closed"));
  CPE_REQUIRE_EQ(server.accounting().requests_served(), std::uint64_t{5});
  CPE_REQUIRE_EQ(server.accounting().active_connections(), std::uint64_t{0});
}

CPE_TEST(contract_server, the_last_answers_before_the_request_bound_arrive) {
  cpe_test::TestAuthority store;
  ServerOptions options;
  options.max_requests_per_connection = 3;
  Runtime runtime(store.authority(), options);
  for (int round = 0; round < 5; ++round) {
    net::Socket peer = net::connect_to("127.0.0.1", runtime.server().port());
    Bytes requests = hello_bytes(1);
    for (std::uint64_t id = 2; id <= 9; ++id) {
      append(requests, frame_bytes(MessageType::StatusRequest, id));
    }
    peer.send_all(requests);
    const auto closed = static_cast<std::uint64_t>(round) + 1;
    wait_until([&] { return runtime.server().accounting().sessions_closed() == closed; });
    CPE_REQUIRE_EQ(read_answer(peer), std::string("hello_response"));
    CPE_REQUIRE_EQ(read_answer(peer), std::string("status_response"));
    CPE_REQUIRE_EQ(read_answer(peer), std::string("status_response"));
    CPE_REQUIRE_EQ(read_answer(peer), std::string("closed"));
  }
  CPE_REQUIRE_EQ(runtime.server().accounting().requests_served(), std::uint64_t{15});
  CPE_REQUIRE_EQ(runtime.server().accounting().active_connections(), std::uint64_t{0});
}

CPE_TEST(contract_server, an_option_above_its_bound_is_refused) {
  cpe_test::TestAuthority store;
  const auto outcome = [&store](auto change) {
    ServerOptions options;
    change(options);
    try {
      EpochAuthorityServer server(store.authority(), options);
      return std::string("accepted");
    } catch (const EpochError& error) {
      return std::string(error.explanation().token());
    }
  };
  const std::string invalid = "config.invalid_option";
  CPE_REQUIRE_EQ(outcome([](ServerOptions& o) { o.workers = 0; }), invalid);
  CPE_REQUIRE_EQ(outcome([](ServerOptions& o) { o.workers = dccp::epoch::max_server_workers + 1; }), invalid);
  CPE_REQUIRE_EQ(outcome([](ServerOptions& o) { o.queue_depth = 0; }), invalid);
  CPE_REQUIRE_EQ(outcome([](ServerOptions& o) { o.queue_depth = dccp::epoch::max_server_queue_depth + 1; }), invalid);
  CPE_REQUIRE_EQ(outcome([](ServerOptions& o) { o.max_connections = 0; }), invalid);
  CPE_REQUIRE_EQ(outcome([](ServerOptions& o) { o.max_connections = dccp::epoch::max_server_connections + 1; }),
                 invalid);
  CPE_REQUIRE_EQ(outcome([](ServerOptions& o) { o.max_frame_payload_bytes = 0; }), invalid);
  CPE_REQUIRE_EQ(outcome([](ServerOptions& o) { o.max_frame_payload_bytes = dccp::epoch::max_frame_payload_bytes + 1; }),
                 invalid);
  CPE_REQUIRE_EQ(outcome([](ServerOptions& o) { o.max_requests_per_connection = 0; }), invalid);
  CPE_REQUIRE_EQ(outcome([](ServerOptions& o) {
                   o.max_requests_per_connection = dccp::epoch::max_requests_per_connection + 1;
                 }),
                 invalid);
  CPE_REQUIRE_EQ(outcome([](ServerOptions& o) {
                   o.workers = dccp::epoch::max_server_workers;
                   o.queue_depth = dccp::epoch::max_server_queue_depth;
                   o.max_connections = dccp::epoch::max_server_connections;
                   o.max_requests_per_connection = dccp::epoch::max_requests_per_connection;
                 }),
                 std::string("accepted"));
  CPE_REQUIRE_EQ(outcome([](ServerOptions& o) { o.queue_depth = 1; o.max_connections = 1; o.workers = 1; }),
                 std::string("accepted"));
}

// A shared library allocates through its own operator new on Windows.
#if !defined(CONTROL_PLANE_EPOCH_SHARED_LIBRARY)
CPE_TEST(contract_server, a_failing_allocation_ends_only_its_connection) {
#if defined(_MSC_VER)
  ::_set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
  cpe_test::TestAuthority store;
  Runtime runtime(store.authority());
  EpochAuthorityClient other(runtime.client());

  constexpr std::size_t kPayload = 777001;
  net::Socket peer = net::connect_to("127.0.0.1", runtime.server().port());
  Bytes requests = hello_bytes(1);
  append(requests, frame_bytes(MessageType::StatusRequest, 2, Bytes(kPayload)));
  g_refused_allocation.store(dccp::epoch::frame_header_bytes + kPayload);
  peer.send_all(std::span<const std::byte>(requests).first(hello_bytes().size() + dccp::epoch::frame_header_bytes));
  CPE_REQUIRE_EQ(read_answer(peer), std::string("hello_response"));
  CPE_REQUIRE_EQ(read_answer(peer), std::string("closed"));
  g_refused_allocation.store(0);

  CPE_REQUIRE(other.status().has_value());
  CPE_REQUIRE_EQ(connect_outcome(runtime.client()), std::string("connected"));
  other.close();
  peer.close();
  wait_until([&] { return runtime.server().accounting().active_connections() == 0; });
}
#endif

CPE_TEST(contract_server, an_applied_command_is_never_answered_as_refused) {
  cpe_test::TestAuthority store;
  const std::string name(90, 'c');
  dccp::epoch::RegisterControllerRequest request;
  request.controller = cpe_test::controller_id(name);
  request.provenance = cpe_test::provenance_input("c");
  // Room for the request, and for a refusal, but not for the registration.
  ServerOptions options;
  options.max_frame_payload_bytes = wire::encode_register_request(request).size();
  Runtime runtime(store.authority(), options);
  EpochAuthorityClient client(runtime.client());
  const auto answer = client.register_controller(request);
  const bool applied = store.authority().controller_record(cpe_test::controller_id(name)).has_value();
  CPE_REQUIRE(applied);
  CPE_REQUIRE_MSG(answer.has_value(), answer.rejection().to_string());
}

CPE_TEST(contract_server, a_malformed_handshake_is_answered) {
  cpe_test::TestAuthority store;
  Runtime runtime(store.authority());
  net::Socket peer = net::connect_to("127.0.0.1", runtime.server().port());
  peer.send_all(frame_bytes(MessageType::HelloRequest, 4, Bytes(3)));
  const std::optional<Frame> answer = next_frame(peer);
  CPE_REQUIRE(answer.has_value());
  CPE_REQUIRE_EQ(answer->header().request_id, std::uint64_t{4});
  CPE_REQUIRE(answer->header().type == MessageType::ErrorResponse);
  CPE_REQUIRE_EQ(read_answer(peer), std::string("closed"));
}

CPE_TEST(contract_server, stop_returns_although_a_peer_never_reads_its_answers) {
  // Large answers fill the buffers of a peer that only sends.
  std::vector<std::string> scopes = cpe_test::default_scopes();
  for (int index = 0; index < 59; ++index) {
    scopes.push_back("scope-" + std::to_string(index) + std::string(80, 'x'));
  }
  cpe_test::TestAuthority store("facility-alpha", "authority-root", scopes);
  Runtime runtime(store.authority());
  net::Socket peer = net::connect_to("127.0.0.1", runtime.server().port());
  peer.send_all(hello_bytes(1));
  std::thread sender([&peer] {
    try {
      Bytes requests;
      for (std::uint64_t id = 2; id < 102; ++id) {
        append(requests, frame_bytes(MessageType::StatusRequest, id));
      }
      while (true) {
        peer.send_all(requests);
      }
    } catch (const EpochError&) {
      // The runtime has ended the connection.
    }
  });
  std::uint64_t seen = 0;
  for (int unchanged = 0; unchanged < 20;) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    const std::uint64_t served = runtime.server().accounting().requests_served();
    unchanged = served == seen && served > 1 ? unchanged + 1 : 0;
    seen = served;
  }
  (void)runtime.stop();
  sender.join();
  CPE_REQUIRE_EQ(runtime.server().accounting().active_connections(), std::uint64_t{0});
}

CPE_TEST(contract_server, a_port_in_use_is_refused_and_leaves_nothing_behind) {
  cpe_test::TestAuthority store;
  Runtime runtime(store.authority());
  ServerOptions same;
  same.port = runtime.server().port();
  CPE_REQUIRE_THROWS_CODE(EpochAuthorityServer(store.authority(), same), ErrorCode::ListenFailed);
  EpochAuthorityClient client(runtime.client());
  CPE_REQUIRE(client.status().has_value());
}

CPE_TEST(contract_server, a_vanished_peer_does_not_end_the_runtime) {
  cpe_test::TestAuthority store;
  Runtime runtime(store.authority());
  for (std::uint64_t round = 1; round <= 10; ++round) {
    net::Socket peer = net::connect_to("127.0.0.1", runtime.server().port());
    Bytes requests = hello_bytes(1);
    for (std::uint64_t id = 2; id < 200; ++id) {
      append(requests, frame_bytes(MessageType::StatusRequest, id));
    }
    peer.send_all(requests);
    peer.close();
    wait_until([&] { return runtime.server().accounting().sessions_closed() == round; });
  }
  CPE_REQUIRE_EQ(connect_outcome(runtime.client()), std::string("connected"));
}

namespace {

/// A child process that got every handle a child can get, and only holds them.
class HoldingChild {
 public:
  HoldingChild() {
#if defined(_WIN32)
    wchar_t program[1024];
    const DWORD length = ::GetModuleFileNameW(nullptr, program, 1024);
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    // Suspended: it holds its handles without ever running.
    if (length == 0 || length >= 1024 ||
        ::CreateProcessW(program, nullptr, nullptr, nullptr, TRUE, CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr,
                         nullptr, &startup, &process_) == 0) {
      throw cpe_test::Failure("could not start the holding child");
    }
#else
    int started[2] = {-1, -1};
    if (::pipe(started) != 0) {
      throw cpe_test::Failure("could not create a pipe");
    }
    ::fcntl(started[1], F_SETFD, FD_CLOEXEC);
    process_ = ::fork();
    if (process_ == 0) {
      ::execl("/bin/sleep", "sleep", "100000", static_cast<char*>(nullptr));
      ::_exit(127);
    }
    ::close(started[1]);
    char nothing = 0;
    while (::read(started[0], &nothing, 1) > 0) {
    }
    ::close(started[0]);
#endif
  }
  ~HoldingChild() {
#if defined(_WIN32)
    ::TerminateProcess(process_.hProcess, 0);
    ::WaitForSingleObject(process_.hProcess, INFINITE);
    ::CloseHandle(process_.hThread);
    ::CloseHandle(process_.hProcess);
#else
    ::kill(process_, SIGKILL);
    ::waitpid(process_, nullptr, 0);
#endif
  }
  HoldingChild(const HoldingChild&) = delete;
  HoldingChild& operator=(const HoldingChild&) = delete;

 private:
#if defined(_WIN32)
  PROCESS_INFORMATION process_{};
#else
  pid_t process_ = -1;
#endif
};

}  // namespace

CPE_TEST(contract_server, a_child_process_does_not_keep_the_port_of_a_stopped_runtime) {
  cpe_test::TestAuthority store;
  auto server = std::make_unique<EpochAuthorityServer>(store.authority(), ServerOptions{});
  ServerOptions again;
  again.port = server->port();
  const HoldingChild child;
  server->stop();
  server.reset();
  CPE_REQUIRE_NO_THROW(EpochAuthorityServer(store.authority(), again));
}
