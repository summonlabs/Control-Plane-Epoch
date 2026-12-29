// Control Plane Epoch 1.0.0 - Summon Software Labs
// The framed connection of runtime and client: hostile frames, and a client after a failure.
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

/// An authority under the control of the case: it answers one connection.
class ScriptedAuthority {
 public:
  template <class Script>
  explicit ScriptedAuthority(Script script) {
    listener_.bind_and_listen("127.0.0.1", 0, 4);
    thread_ = std::thread([this, script] {
      try {
        net::Socket peer;
        while (!peer.valid()) {
          peer = listener_.accept_one(50);
        }
        script(peer);
        // Until the client has closed its side.
        while (next_frame(peer).has_value()) {
        }
      } catch (const std::exception&) {
        // The client has gone.
      }
    });
  }
  ~ScriptedAuthority() { thread_.join(); }
  ScriptedAuthority(const ScriptedAuthority&) = delete;
  ScriptedAuthority& operator=(const ScriptedAuthority&) = delete;

  [[nodiscard]] ClientOptions client() const {
    ClientOptions options;
    options.port = listener_.bound_port();
    return options;
  }

 private:
  net::Listener listener_;
  std::thread thread_;
};

[[nodiscard]] Bytes hello_answer(std::uint64_t request_id) {
  wire::HelloResponsePayload hello;
  hello.protocol_version = static_cast<std::uint16_t>(dccp::epoch::protocol_version);
  return frame_bytes(MessageType::HelloResponse, request_id, wire::encode_hello_response(hello));
}

[[nodiscard]] Bytes error_answer(std::uint64_t request_id, ErrorCode code) {
  wire::ErrorPayload error;
  error.code = code;
  error.detail = "scripted";
  return frame_bytes(MessageType::ErrorResponse, request_id, wire::encode_error(error));
}

[[nodiscard]] std::string status_outcome(EpochAuthorityClient& client) {
  try {
    const auto status = client.status();
    return status.has_value() ? "status" : std::string(status.rejection().token());
  } catch (const EpochError& error) {
    return std::string(error.explanation().token());
  }
}

/// Sends the bytes on a fresh connection and returns the first answer.
[[nodiscard]] std::string answer_to(std::uint16_t port, const Bytes& bytes) {
  net::Socket peer = net::connect_to("127.0.0.1", port);
  peer.send_all(bytes);
  return read_answer(peer);
}

[[nodiscard]] Bytes changed(Bytes bytes, std::size_t offset, std::uint8_t value) {
  bytes[offset] = static_cast<std::byte>(value);
  return bytes;
}

}  // namespace

CPE_TEST(contract_network, a_bad_header_is_refused_before_its_payload_is_awaited) {
  cpe_test::TestAuthority store;
  Runtime runtime(store.authority());
  const std::uint16_t port = runtime.server().port();
  // The header alone, declaring a payload that never follows.
  Bytes header = frame_bytes(MessageType::StatusRequest, 5, Bytes(1000));
  header.resize(dccp::epoch::frame_header_bytes);
  CPE_REQUIRE_EQ(answer_to(port, changed(header, 0, 'X')), std::string("protocol.frame_magic"));
  CPE_REQUIRE_EQ(answer_to(port, changed(header, 4, 9)), std::string("protocol.version_unsupported"));
  CPE_REQUIRE_EQ(answer_to(port, changed(header, 8, 1)), std::string("protocol.malformed_payload"));
  CPE_REQUIRE_EQ(answer_to(port, changed(header, 6, 77)), std::string("protocol.message_type_unknown"));
  CPE_REQUIRE_EQ(answer_to(port, changed(header, 23, 0x7f)), std::string("protocol.frame_too_large"));
  // The magic is judged before the length.
  CPE_REQUIRE_EQ(answer_to(port, changed(changed(header, 23, 0x7f), 0, 'G')), std::string("protocol.frame_magic"));
  CPE_REQUIRE_EQ(connect_outcome(runtime.client()), std::string("connected"));
}

CPE_TEST(contract_network, frames_in_pieces_and_in_one_packet_are_answered_in_order) {
  cpe_test::TestAuthority store;
  Runtime runtime(store.authority());
  net::Socket peer = net::connect_to("127.0.0.1", runtime.server().port());
  for (const std::byte single : hello_bytes(1)) {
    peer.send_all(std::span<const std::byte>(&single, 1));
  }
  CPE_REQUIRE_EQ(read_answer(peer), std::string("hello_response"));
  Bytes several;
  append(several, frame_bytes(MessageType::StatusRequest, 2));
  append(several, frame_bytes(MessageType::StatusResponse, 3));        // an answer is no request
  append(several, frame_bytes(MessageType::RevokeRequest, 4, Bytes(9)));  // no such payload
  append(several, frame_bytes(MessageType::StatusRequest, 0));
  peer.send_all(several);
  const std::vector<std::pair<std::uint64_t, bool>> expected{{2, false}, {3, true}, {4, true}, {0, false}};
  for (const auto& [id, refused] : expected) {
    const std::optional<Frame> answer = next_frame(peer);
    CPE_REQUIRE(answer.has_value());
    CPE_REQUIRE_EQ(answer->header().request_id, id);
    CPE_REQUIRE_EQ(answer->header().type == MessageType::ErrorResponse, refused);
  }
  // A frame that is damaged on its way ends the connection with its reason.
  Bytes damaged = frame_bytes(MessageType::RevokeRequest, 5, Bytes(9));
  damaged.back() = std::byte{1};
  peer.send_all(damaged);
  CPE_REQUIRE_EQ(read_answer(peer), std::string("protocol.frame_digest_mismatch"));
  CPE_REQUIRE_EQ(read_answer(peer), std::string("closed"));
}

CPE_TEST(contract_network, a_request_above_the_bound_of_the_runtime_is_refused_by_its_code) {
  cpe_test::TestAuthority store;
  const auto root = store.root_authority();
  ServerOptions options;
  options.max_frame_payload_bytes = 100;
  Runtime runtime(store.authority(), options);
  EpochAuthorityClient client(runtime.client());
  std::string code;
  try {
    code = std::string(client.validate_mutation(root, cpe_test::scope_name("epoch.advance")).to_string());
  } catch (const EpochError& error) {
    code = "thrown " + std::string(error.explanation().token());
  }
  CPE_REQUIRE_MSG(code.find("protocol.frame_too_large") != std::string::npos && code.find("thrown") == std::string::npos,
                  code);
  CPE_REQUIRE(client.closed());
}

CPE_TEST(contract_network, a_client_reads_the_reason_why_its_connection_is_refused) {
  for (const ErrorCode code : {ErrorCode::ServerStopping, ErrorCode::ConnectionLimitReached}) {
    ScriptedAuthority authority([code](net::Socket& peer) { peer.send_all(error_answer(0, code)); });
    CPE_REQUIRE_EQ(connect_outcome(authority.client()), std::string(dccp::epoch::error_token(code)));
  }
  ScriptedAuthority authority([](net::Socket& peer) {
    (void)next_frame(peer);
    peer.send_all(hello_answer(1));
    (void)next_frame(peer);
    peer.send_all(error_answer(0, ErrorCode::ServerStopping));
  });
  EpochAuthorityClient client(authority.client());
  const auto status = client.status();
  CPE_REQUIRE(!status.has_value());
  CPE_REQUIRE(status.code() == ErrorCode::ServerStopping);
  CPE_REQUIRE(status.rejection().retryable());
  CPE_REQUIRE(client.closed());
}

CPE_TEST(contract_network, a_client_never_uses_a_connection_after_a_broken_exchange) {
  const Bytes good = frame_bytes(MessageType::ErrorResponse, 2, wire::encode_error({ErrorCode::EpochZero, "late"}));
  struct Broken {
    std::string code;
    Bytes bytes;
  };
  const std::vector<Broken> cases{
      {"protocol.request_id_mismatch", frame_bytes(MessageType::StatusResponse, 9)},
      {"protocol.frame_magic", changed(good, 0, 'X')},
      {"protocol.version_unsupported", changed(good, 4, 9)},
      {"protocol.frame_too_large", changed(good, 23, 0x7f)},
      {"protocol.frame_digest_mismatch", changed(good, good.size() - 1, 0)},
  };
  for (const Broken& broken : cases) {
    // The broken answer is followed by one that fits the next request.
    ScriptedAuthority authority([bytes = broken.bytes](net::Socket& peer) {
      (void)next_frame(peer);
      peer.send_all(hello_answer(1));
      (void)next_frame(peer);
      Bytes answers = bytes;
      append(answers, error_answer(3, ErrorCode::EpochZero));
      peer.send_all(answers);
    });
    EpochAuthorityClient client(authority.client());
    CPE_REQUIRE_EQ(status_outcome(client), broken.code);
    CPE_REQUIRE_MSG(client.closed(), broken.code + " left the connection open");
    CPE_REQUIRE_EQ(status_outcome(client), std::string("io.socket_closed"));
  }
}

CPE_TEST(contract_network, a_client_bound_outside_the_limits_is_refused) {
  cpe_test::TestAuthority store;
  Runtime runtime(store.authority());
  ClientOptions options = runtime.client();
  options.max_frame_payload_bytes = 0;
  CPE_REQUIRE_EQ(connect_outcome(options), std::string("config.invalid_option"));
  options.max_frame_payload_bytes = dccp::epoch::max_frame_payload_bytes + 1;
  CPE_REQUIRE_EQ(connect_outcome(options), std::string("config.invalid_option"));
  options.max_frame_payload_bytes = dccp::epoch::max_frame_payload_bytes;
  CPE_REQUIRE_EQ(connect_outcome(options), std::string("connected"));
}

CPE_TEST(contract_network, a_request_that_was_never_sent_is_not_counted_as_served) {
  cpe_test::TestAuthority store;
  Runtime runtime(store.authority());
  ClientOptions options = runtime.client();
  options.max_frame_payload_bytes = 1024;
  EpochAuthorityClient client(options);
  dccp::epoch::AcquireAuthorityRequest request;
  request.controller = cpe_test::controller_id("authority-root");
  std::vector<std::string> scopes;
  for (int index = 0; index < 20; ++index) {
    scopes.push_back("scope-" + std::to_string(index) + std::string(80, 'x'));
  }
  request.scopes = cpe_test::scope_set(scopes);
  request.provenance = cpe_test::provenance_input();
  CPE_REQUIRE_THROWS_CODE(client.acquire_authority(request), ErrorCode::FrameTooLarge);
  CPE_REQUIRE(client.status().has_value());
  CPE_REQUIRE_EQ(client.request_count(), std::uint64_t{2});
}

CPE_TEST(contract_network, a_closed_client_reports_it_and_a_new_one_connects) {
  cpe_test::TestAuthority store;
  Runtime runtime(store.authority());
  EpochAuthorityClient client(runtime.client());
  client.close();
  client.close();
  CPE_REQUIRE(client.closed());
  CPE_REQUIRE_EQ(status_outcome(client), std::string("io.socket_closed"));
  EpochAuthorityClient next(runtime.client());
  CPE_REQUIRE_EQ(status_outcome(next), std::string("status"));
}

CPE_TEST(contract_network, a_peer_inside_a_frame_keeps_nobody_waiting) {
  cpe_test::TestAuthority store;
  ServerOptions options;
  options.workers = 1;
  Runtime runtime(store.authority(), options);
  std::vector<net::Socket> slow;
  for (std::size_t index = 0; index < 5; ++index) {
    slow.push_back(net::connect_to("127.0.0.1", runtime.server().port()));
    slow.back().send_all(std::span<const std::byte>(hello_bytes()).first(10 + index * 11));
  }
  EpochAuthorityClient client(runtime.client());
  CPE_REQUIRE_EQ(status_outcome(client), std::string("status"));
  slow.clear();
  client.close();
  wait_until([&] { return runtime.server().accounting().active_connections() == 0; });
}

CPE_TEST(contract_network, a_client_older_than_the_domain_receives_its_grant) {
  cpe_test::TempDirectory directory;
  dccp::epoch::StoreOpenOptions store;
  store.directory = directory.file("store");
  ControlPlaneEpochAuthority authority(store);
  Runtime runtime(authority);
  EpochAuthorityClient client(runtime.client());
  CPE_REQUIRE(!client.endpoint().initialized());

  dccp::epoch::AcquireAuthorityRequest request;
  request.controller = cpe_test::controller_id("authority-root");
  request.scopes = cpe_test::scope_set({"authority.grant", "authority.revoke", "epoch.advance"});
  request.provenance = cpe_test::provenance_input();
  CPE_REQUIRE_EQ(std::string(client.acquire_authority(request).rejection().token()),
                 std::string(dccp::epoch::error_token(ErrorCode::StoreNotInitialized)));

  dccp::epoch::InitializeDomainRequest domain;
  domain.domain = cpe_test::domain_id();
  domain.authority_root = request.controller;
  domain.scopes = cpe_test::scope_list(cpe_test::default_scopes());
  domain.provenance = cpe_test::provenance_input();
  CPE_REQUIRE(authority.initialize(std::move(domain)).has_value());
  request.incarnation = authority.controller_record(request.controller).value().incarnation_id();
  const std::uint64_t before = authority.status().live_grant_count();
  const auto grant = client.acquire_authority(request);
  CPE_REQUIRE_EQ(authority.status().live_grant_count(), before + 1);
  CPE_REQUIRE_MSG(grant.has_value(), grant.rejection().to_string());
  CPE_REQUIRE(client.validate_mutation(*grant.value().mutation_authority(), cpe_test::scope_name("epoch.advance"))
                  .accepted());
}
