// Control Plane Epoch 1.0.0 - Summon Software Labs
// What crosses the wire: every payload in both directions, and what a remote
// consumer hears where a local one hears something.
#include <algorithm>
#include <cstdint>
#include <functional>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "control_plane_epoch/client.hpp"
#include "control_plane_epoch/control_plane_epoch.hpp"
#include "control_plane_epoch/protocol.hpp"
#include "control_plane_epoch/server.hpp"

#include "socket.hpp"
#include "test_harness.hpp"
#include "test_support.hpp"
#include "wire.hpp"

using namespace dccp::epoch;
using dccp::epoch::detail::CanonicalWriter;
using dccp::epoch::detail::Payload;

namespace {

constexpr std::uint64_t kLargest = std::numeric_limits<std::uint64_t>::max();

/// An identifier of the given length whose beginning tells it apart.
std::string name_of(const std::string& start, std::size_t length) {
  std::string text = start;
  while (text.size() < length) {
    text.push_back(static_cast<char>('a' + static_cast<char>(text.size() % 26)));
  }
  text.resize(length);
  return text;
}

ControllerIncarnationId incarnation_of(std::string_view text) {
  return ControllerIncarnationId::from_digest(cpe_test::digest_of(text));
}

ProvenanceInput provenance_with(ProvenanceSourceKind kind, bool external, std::size_t length) {
  std::optional<ExternalRef> reference;
  if (external) {
    const std::size_t kind_length = std::min(length, max_external_reference_kind_length);
    const std::size_t value_length = length > max_identifier_length - 1 ? max_external_reference_length : length;
    auto parsed = ExternalRef::parse(name_of("asi", kind_length), std::string(value_length, 'v'));
    CPE_REQUIRE_MSG(parsed.has_value(), parsed.rejection().to_string());
    reference = parsed.move_value();
  }
  const std::string note = length > max_identifier_length - 1 ? std::string(max_note_length, 'n') : std::string();
  auto source = ProvenanceSourceId::parse(name_of("s", length), "provenance source");
  CPE_REQUIRE(source.has_value());
  auto created = ProvenanceInput::create(kind, source.move_value(), std::move(reference), note);
  CPE_REQUIRE_MSG(created.has_value(), created.rejection().to_string());
  return created.move_value();
}

std::vector<std::string> long_scopes(std::size_t count) {
  std::vector<std::string> names;
  for (std::size_t index = 0; index < count; ++index) {
    names.push_back(name_of("scope" + std::to_string(100 + index) + ".", max_identifier_length));
  }
  return names;
}

template <class Token>
Token token_for(std::size_t length, std::uint64_t number, const AuthorityScopeSet& scopes) {
  auto claims = AuthorityClaims::create(cpe_test::domain_id(name_of("d", length)), Epoch::from_trusted(number),
                                        cpe_test::controller_id(name_of("c", length)), incarnation_of("sponsor"),
                                        GrantId::from_trusted(number == kLargest ? number - 1 : number + 1), scopes);
  CPE_REQUIRE(claims.has_value());
  return Token::from_claims(claims.move_value());
}

std::optional<IdempotencyKey> key_with(bool present, std::size_t length, std::uint64_t number) {
  if (!present) {
    return std::nullopt;
  }
  auto key = IdempotencyKey::create(cpe_test::controller_id(name_of("k", length)), incarnation_of("key"),
                                    OperationSequence::from_trusted(number));
  CPE_REQUIRE(key.has_value());
  return key.move_value();
}

/// One request payload and the decoder that belongs to it.
struct Sample {
  std::string name;
  Payload bytes;
  std::function<void(std::span<const std::byte>)> decode;
};

template <class Decoder>
Sample sample(std::string name, Payload bytes, Decoder decoder) {
  return Sample{std::move(name), std::move(bytes),
                [decoder](std::span<const std::byte> payload) { (void)decoder(payload); }};
}

detail::ProvenanceData provenance_data(std::uint64_t number, bool external) {
  return detail::to_data(provenance_with(ProvenanceSourceKind::Import, external, 9), number, number + 1);
}

detail::GrantData grant_data(std::uint64_t id, const std::vector<std::string>& scopes, bool revoked, bool external) {
  detail::GrantData grant;
  grant.id = id;
  grant.authority_class = AuthorityClass::Observation;
  grant.epoch = 12;
  grant.controller = "worker-a";
  grant.incarnation_number = 13;
  grant.incarnation_id = cpe_test::digest_of("grant incarnation");
  grant.scopes = scopes;
  grant.sequence = 14;
  grant.state = revoked ? detail::GrantState::Revoked : detail::GrantState::Live;
  if (revoked) {
    grant.revoked_by_sequence = 15;
  }
  grant.provenance = provenance_data(16, external);
  grant.record_digest = detail::compute_grant_digest(grant);
  return grant;
}

detail::ControllerData controller_data(bool fenced, std::size_t superseded, bool external) {
  detail::ControllerData controller;
  controller.controller = "worker-b";
  controller.incarnation_number = 21;
  controller.incarnation_id = cpe_test::digest_of("controller incarnation");
  controller.incarnation_state = fenced ? IncarnationState::Revoked : IncarnationState::Superseded;
  controller.registration_count = 22;
  controller.first_registered_epoch = 23;
  controller.latest_registered_epoch = 24;
  if (fenced) {
    controller.revocation_through_incarnation = 25;
  }
  for (std::size_t index = 0; index < superseded; ++index) {
    controller.superseded_incarnations.push_back(cpe_test::digest_of("older " + std::to_string(index)));
  }
  controller.latest_registration_provenance = provenance_data(26, external);
  controller.record_digest = detail::compute_controller_digest(controller);
  return controller;
}

detail::RevocationData revocation_data(bool of_grant, bool replayed, bool external) {
  detail::RevocationData revocation;
  revocation.sequence = 31;
  revocation.target_kind = of_grant ? RevocationTargetKind::Grant : RevocationTargetKind::ControllerIncarnations;
  revocation.controller = "worker-c";
  if (of_grant) {
    revocation.grant = 32;
  } else {
    revocation.through_incarnation = 33;
  }
  revocation.reason = RevocationReason::Decommission;
  revocation.epoch = 34;
  revocation.issued_by = "authority-root";
  revocation.issued_by_incarnation = cpe_test::digest_of("issuer");
  revocation.issued_by_grant = 35;
  revocation.fenced_grant_count = 36;
  revocation.replayed = replayed;
  revocation.provenance = provenance_data(37, external);
  revocation.previous_record_digest = cpe_test::digest_of("previous revocation");
  revocation.record_digest = detail::compute_revocation_digest(revocation);
  return revocation;
}

detail::TransitionData transition_data(bool origin, bool external) {
  detail::TransitionData transition;
  transition.sequence = 41;
  transition.origin = origin;
  transition.base_epoch = origin ? 0 : 42;
  transition.new_epoch = 43;
  transition.reason = EpochTransitionReason::FacilityReconfiguration;
  transition.committed_by = "authority-root";
  transition.committed_by_incarnation = cpe_test::digest_of("committer");
  transition.committed_by_grant = 44;
  transition.fenced_grant_count = 45;
  transition.controller_count = 46;
  transition.provenance = provenance_data(47, external);
  transition.previous_record_digest = cpe_test::digest_of("previous transition");
  transition.record_digest = detail::compute_transition_digest(transition);
  return transition;
}

/// The bytes of a record hold every field of it, and the encoders of records are
/// injective: equal bytes are equal records, field by field.
template <class Record, class Encoder>
bool same_record(const Record& lhs, const Record& rhs, Encoder encoder) {
  CanonicalWriter first(1u << 20);
  CanonicalWriter second(1u << 20);
  encoder(first, lhs);
  encoder(second, rhs);
  return first.data() == second.data();
}

/// One runtime over an authority, with its accept loop on its own thread.
class Runtime {
 public:
  explicit Runtime(ControlPlaneEpochAuthority& authority) : server_(authority, ServerOptions{}) {
    server_.start();
    acceptor_ = std::thread([this] { (void)server_.accept_until(0); });
  }
  ~Runtime() {
    server_.stop();
    if (acceptor_.joinable()) {
      acceptor_.join();
    }
  }
  Runtime(const Runtime&) = delete;
  Runtime& operator=(const Runtime&) = delete;

  [[nodiscard]] std::uint16_t port() const { return server_.port(); }
  [[nodiscard]] ClientOptions client_options() const {
    ClientOptions options;
    options.port = server_.port();
    return options;
  }

 private:
  EpochAuthorityServer server_;
  std::thread acceptor_;
};

/// A peer that sends what no typed client would send.
class RawPeer {
 public:
  explicit RawPeer(std::uint16_t port) : socket_(net::connect_to("127.0.0.1", port)) {
    detail::HelloPayload hello;
    hello.protocol_version = static_cast<std::uint16_t>(protocol_version);
    hello.max_frame_payload_bytes = 0;
    const std::optional<Frame> answer = ask(MessageType::HelloRequest, detail::encode_hello_request(hello));
    CPE_REQUIRE(answer.has_value());
    CPE_REQUIRE(answer->header().type == MessageType::HelloResponse);
  }

  /// The answer, or nothing when the runtime closed the connection instead.
  std::optional<Frame> ask(MessageType type, const Payload& payload) {
    FrameHeader header;
    header.type = type;
    header.request_id = ++requests_;
    std::vector<std::byte> bytes;
    CPE_REQUIRE(encode_frame(Frame(header, payload), bytes).has_value());
    try {
      socket_.send_all(std::span<const std::byte>(bytes));
      std::vector<std::byte> answer(frame_header_bytes);
      if (!socket_.recv_exact(std::span<std::byte>(answer))) {
        return std::nullopt;
      }
      std::size_t length = 0;
      for (std::size_t index = 0; index < 4; ++index) {
        length |= static_cast<std::size_t>(answer[20 + index]) << (8 * index);
      }
      CPE_REQUIRE(length <= max_frame_payload_bytes);
      answer.resize(frame_header_bytes + length);
      if (length > 0 && !socket_.recv_exact(std::span<std::byte>(answer).subspan(frame_header_bytes))) {
        return std::nullopt;
      }
      Result<Frame> frame = decode_frame(std::span<const std::byte>(answer));
      CPE_REQUIRE_MSG(frame.has_value(), frame.rejection().to_string());
      CPE_REQUIRE_EQ(frame.value().header().request_id, requests_);
      return frame.move_value();
    } catch (const EpochError&) {
      return std::nullopt;
    }
  }

 private:
  net::Socket socket_;
  std::uint64_t requests_ = 0;
};

/// Every request with every optional field present and absent, short and at the
/// bounds of its texts, lists, and counters.
std::vector<Sample> request_samples() {
  std::vector<Sample> samples;
  for (const std::size_t length : {std::size_t{5}, max_identifier_length}) {
    const std::uint64_t number = length == max_identifier_length ? kLargest : 7;
    const AuthorityScopeSet scopes = cpe_test::scope_set(
        length == max_identifier_length ? long_scopes(max_scopes_per_authority)
                                        : std::vector<std::string>{"facility.a", "facility.b"});
    for (const bool external : {false, true}) {
      for (const bool keyed : {false, true}) {
        const std::string suffix = " length=" + std::to_string(length) + " external=" + std::to_string(external) +
                                   " key=" + std::to_string(keyed);
        const ProvenanceInput provenance = provenance_with(ProvenanceSourceKind::Recovery, external, length);

        RegisterControllerRequest registration;
        registration.controller = cpe_test::controller_id(name_of("r", length));
        registration.provenance = provenance;
        registration.idempotency = key_with(keyed, length, number);
        const RegisterControllerRequest registration_back =
            detail::decode_register_request(detail::encode_register_request(registration));
        CPE_REQUIRE(registration_back.controller == registration.controller);
        CPE_REQUIRE(registration_back.provenance == registration.provenance);
        CPE_REQUIRE(registration_back.idempotency == registration.idempotency);
        samples.push_back(sample("register" + suffix, detail::encode_register_request(registration),
                                 detail::decode_register_request));

        for (const bool sponsored : {false, true}) {
          AcquireAuthorityRequest acquire;
          acquire.authority_class = sponsored ? AuthorityClass::Observation : AuthorityClass::Mutation;
          acquire.controller = cpe_test::controller_id(name_of("a", length));
          acquire.incarnation = incarnation_of("acquirer");
          acquire.scopes = scopes;
          if (sponsored) {
            acquire.sponsor = token_for<MutationAuthority>(length, number, scopes);
          }
          acquire.provenance = provenance;
          acquire.idempotency = key_with(keyed, length, number);
          const AcquireAuthorityRequest back =
              detail::decode_acquire_request(detail::encode_acquire_request(acquire));
          CPE_REQUIRE(back.authority_class == acquire.authority_class);
          CPE_REQUIRE(back.controller == acquire.controller);
          CPE_REQUIRE(back.incarnation == acquire.incarnation);
          CPE_REQUIRE(back.scopes == acquire.scopes);
          CPE_REQUIRE(back.sponsor == acquire.sponsor);
          CPE_REQUIRE(back.provenance == acquire.provenance);
          CPE_REQUIRE(back.idempotency == acquire.idempotency);
          samples.push_back(sample("acquire" + suffix + " sponsor=" + std::to_string(sponsored),
                                   detail::encode_acquire_request(acquire), detail::decode_acquire_request));
        }

        AdvanceEpochRequest advance;
        advance.expected_current = Epoch::from_trusted(number);
        advance.authority = token_for<MutationAuthority>(length, number, scopes);
        advance.reason = EpochTransitionReason::Fencing;
        advance.provenance = provenance;
        advance.idempotency = key_with(keyed, length, number);
        const AdvanceEpochRequest advance_back = detail::decode_advance_request(detail::encode_advance_request(advance));
        CPE_REQUIRE(advance_back.expected_current == advance.expected_current);
        CPE_REQUIRE(advance_back.authority == advance.authority);
        CPE_REQUIRE(advance_back.reason == advance.reason);
        CPE_REQUIRE(advance_back.provenance == advance.provenance);
        CPE_REQUIRE(advance_back.idempotency == advance.idempotency);
        samples.push_back(sample("advance" + suffix, detail::encode_advance_request(advance),
                                 detail::decode_advance_request));

        const ControllerId fenced = cpe_test::controller_id(name_of("f", length));
        for (const RevocationTarget& target :
             {RevocationTarget::controller_all(fenced),
              RevocationTarget::controller_through(fenced, IncarnationNumber::from_trusted(number)),
              RevocationTarget::grant(GrantId::from_trusted(number), fenced)}) {
          RevokeAuthorityRequest revoke;
          revoke.target = target;
          revoke.reason = RevocationReason::IncarnationFencing;
          revoke.authority = token_for<MutationAuthority>(length, number, scopes);
          revoke.provenance = provenance;
          revoke.idempotency = key_with(keyed, length, number);
          const RevokeAuthorityRequest back = detail::decode_revoke_request(detail::encode_revoke_request(revoke));
          CPE_REQUIRE(back.target == revoke.target);
          CPE_REQUIRE(back.target.kind() == revoke.target.kind());
          CPE_REQUIRE(back.reason == revoke.reason);
          CPE_REQUIRE(back.authority == revoke.authority);
          CPE_REQUIRE(back.provenance == revoke.provenance);
          CPE_REQUIRE(back.idempotency == revoke.idempotency);
          samples.push_back(sample("revoke " + target.to_string() + suffix, detail::encode_revoke_request(revoke),
                                   detail::decode_revoke_request));
        }
      }
    }

    detail::ValidateRequestPayload validate;
    validate.token = token_for<ObservationAuthority>(length, number, scopes).to_string();
    validate.scope = name_of("v", length);
    const detail::ValidateRequestPayload validate_back =
        detail::decode_validate_request(detail::encode_validate_request(validate));
    CPE_REQUIRE_EQ(validate_back.token, validate.token);
    CPE_REQUIRE_EQ(validate_back.scope, validate.scope);
    samples.push_back(sample("validate", detail::encode_validate_request(validate), detail::decode_validate_request));

    auto claim = RecoveredStateClaim::create(cpe_test::domain_id(name_of("d", length)), Epoch::from_trusted(number),
                                             cpe_test::controller_id(name_of("p", length)), incarnation_of("producer"),
                                             cpe_test::scope_name(name_of("q", length)),
                                             cpe_test::digest_of("content"));
    CPE_REQUIRE(claim.has_value());
    CPE_REQUIRE(detail::decode_qualify_request(detail::encode_qualify_request(claim.value())) == claim.value());
    samples.push_back(sample("qualify", detail::encode_qualify_request(claim.value()), detail::decode_qualify_request));

    for (const bool from : {false, true}) {
      const std::optional<std::uint64_t> cursor = from ? std::optional<std::uint64_t>(number) : std::nullopt;
      const detail::HistoryRequestPayload history{cursor, number - 1};
      const auto history_back = detail::decode_history_request(detail::encode_history_request(history));
      CPE_REQUIRE(history_back.from_sequence == cursor);
      CPE_REQUIRE_EQ(history_back.limit, number - 1);
      samples.push_back(sample("history", detail::encode_history_request(history), detail::decode_history_request));

      const detail::RevocationsRequestPayload revocations{cursor, number - 1};
      const auto revocations_back = detail::decode_revocations_request(detail::encode_revocations_request(revocations));
      CPE_REQUIRE(revocations_back.from_sequence == cursor);
      CPE_REQUIRE_EQ(revocations_back.limit, number - 1);
      samples.push_back(
          sample("revocations", detail::encode_revocations_request(revocations), detail::decode_revocations_request));

      const detail::GrantsRequestPayload grants{cursor, number - 1};
      const auto grants_back = detail::decode_grants_request(detail::encode_grants_request(grants));
      CPE_REQUIRE(grants_back.from_grant == cursor);
      CPE_REQUIRE_EQ(grants_back.limit, number - 1);
      samples.push_back(sample("grants", detail::encode_grants_request(grants), detail::decode_grants_request));

      const std::optional<std::string> name = from ? std::optional<std::string>(name_of("c", length)) : std::nullopt;
      const detail::ControllersRequestPayload controllers{name, number - 1};
      const auto controllers_back = detail::decode_controllers_request(detail::encode_controllers_request(controllers));
      CPE_REQUIRE(controllers_back.from_controller == name);
      CPE_REQUIRE_EQ(controllers_back.limit, number - 1);
      samples.push_back(
          sample("controllers", detail::encode_controllers_request(controllers), detail::decode_controllers_request));
    }

    const detail::HelloPayload hello{1, static_cast<std::uint16_t>(number & 0xFFFFu)};
    const detail::HelloPayload hello_back = detail::decode_hello_request(detail::encode_hello_request(hello));
    CPE_REQUIRE_EQ(hello_back.protocol_version, hello.protocol_version);
    CPE_REQUIRE_EQ(hello_back.max_frame_payload_bytes, hello.max_frame_payload_bytes);
    samples.push_back(sample("hello", detail::encode_hello_request(hello), detail::decode_hello_request));
  }
  return samples;
}

/// Every answer, with a value of its own in every field so that two fields that
/// change places are seen.
std::vector<Sample> response_samples() {
  std::vector<Sample> samples;

  detail::HelloResponsePayload hello;
  hello.protocol_version = 1;
  hello.max_frame_payload_bytes = 2;
  hello.domain = "facility-alpha";
  hello.domain_instance = 3;
  hello.epoch = 4;
  hello.generation = 5;
  hello.initialized = true;
  const detail::HelloResponsePayload hello_back = detail::decode_hello_response(detail::encode_hello_response(hello));
  CPE_REQUIRE_EQ(hello_back.protocol_version, 1);
  CPE_REQUIRE_EQ(hello_back.max_frame_payload_bytes, 2);
  CPE_REQUIRE_EQ(hello_back.domain, hello.domain);
  CPE_REQUIRE_EQ(hello_back.domain_instance, 3u);
  CPE_REQUIRE_EQ(hello_back.epoch, 4u);
  CPE_REQUIRE_EQ(hello_back.generation, 5u);
  CPE_REQUIRE(hello_back.initialized);
  samples.push_back(sample("hello response", detail::encode_hello_response(hello), detail::decode_hello_response));
  const detail::HelloResponsePayload bare =
      detail::decode_hello_response(detail::encode_hello_response(detail::HelloResponsePayload{}));
  CPE_REQUIRE(bare.domain.empty());
  CPE_REQUIRE(!bare.initialized);

  for (const bool external : {false, true}) {
    detail::ControllerData registered = controller_data(false, 0, external);
    const detail::ProvenanceData provenance = provenance_data(51, external);
    const ControllerRegistration registration = detail::RecordFactory::make_registration(registered, provenance);
    const ControllerRegistration registration_back =
        detail::decode_register_response(detail::encode_register_response(registration));
    CPE_REQUIRE(registration_back == registration);
    CPE_REQUIRE(registration_back.provenance() == registration.provenance());
    CPE_REQUIRE(registration_back.provenance().record_digest() == registration.provenance().record_digest());
    samples.push_back(sample("register response", detail::encode_register_response(registration),
                             detail::decode_register_response));

    for (const bool flag : {false, true}) {
      const detail::GrantData grant = grant_data(11, {"facility.a", "facility.b"}, flag, external);
      CPE_REQUIRE(same_record(detail::decode_acquire_response(detail::encode_acquire_response(grant)), grant,
                              detail::encode_grant));
      samples.push_back(sample("acquire response", detail::encode_acquire_response(grant),
                               detail::decode_acquire_response));

      const detail::TransitionData transition = transition_data(flag, external);
      CPE_REQUIRE(same_record(detail::decode_transition_response(detail::encode_transition_response(transition)),
                              transition, detail::encode_transition));
      samples.push_back(sample("advance response", detail::encode_transition_response(transition),
                               detail::decode_transition_response));

      for (const bool replayed : {false, true}) {
        const detail::RevocationData revocation = revocation_data(flag, replayed, external);
        CPE_REQUIRE(same_record(detail::decode_revocation_response(detail::encode_revocation_response(revocation)),
                                revocation, detail::encode_revocation));
        samples.push_back(sample("revoke response", detail::encode_revocation_response(revocation),
                                 detail::decode_revocation_response));
      }
    }
  }

  for (const bool matching : {false, true}) {
    for (const bool revalidate : {false, true}) {
      detail::QualificationPayload qualification;
      qualification.verdict = RecoveredStateVerdict::NeedsReconciliation;
      qualification.code = ErrorCode::RecoveredNeedsReconciliation;
      qualification.detail = "produced in epoch 1";
      if (matching) {
        qualification.matching_grant = 61;
      }
      qualification.requires_revalidation = revalidate;
      const auto back = detail::decode_qualification(detail::encode_qualification(qualification));
      CPE_REQUIRE(back.verdict == qualification.verdict);
      CPE_REQUIRE(back.code == qualification.code);
      CPE_REQUIRE_EQ(back.detail, qualification.detail);
      CPE_REQUIRE(back.matching_grant == qualification.matching_grant);
      CPE_REQUIRE_EQ(back.requires_revalidation, revalidate);
      samples.push_back(
          sample("qualify response", detail::encode_qualification(qualification), detail::decode_qualification));
    }
  }

  detail::StatusPayload status;
  status.domain = "facility-alpha";
  status.domain_instance = 71;
  status.epoch = 72;
  status.generation = 73;
  status.authority_root = "authority-root";
  status.controller_count = 74;
  status.live_grant_count = 75;
  status.mutation_grant_count = 76;
  status.observation_grant_count = 77;
  status.declared_scopes = {"facility.a", "facility.b"};
  status.transition_count = 78;
  status.revocation_count = 79;
  status.idempotency_record_count = 80;
  status.snapshot_digest = cpe_test::digest_of("snapshot");
  status.transition_chain_head = cpe_test::digest_of("head");
  status.recovery_outcome = RecoveryOutcome::ReinitializedDamagedStore;
  status.open_mode = StoreOpenMode::ReadOnly;
  const detail::StatusPayload status_back = detail::decode_status(detail::encode_status(status));
  CPE_REQUIRE_EQ(status_back.domain, status.domain);
  CPE_REQUIRE_EQ(status_back.domain_instance, 71u);
  CPE_REQUIRE_EQ(status_back.epoch, 72u);
  CPE_REQUIRE_EQ(status_back.generation, 73u);
  CPE_REQUIRE_EQ(status_back.authority_root, status.authority_root);
  CPE_REQUIRE_EQ(status_back.controller_count, 74u);
  CPE_REQUIRE_EQ(status_back.live_grant_count, 75u);
  CPE_REQUIRE_EQ(status_back.mutation_grant_count, 76u);
  CPE_REQUIRE_EQ(status_back.observation_grant_count, 77u);
  CPE_REQUIRE(status_back.declared_scopes == status.declared_scopes);
  CPE_REQUIRE_EQ(status_back.transition_count, 78u);
  CPE_REQUIRE_EQ(status_back.revocation_count, 79u);
  CPE_REQUIRE_EQ(status_back.idempotency_record_count, 80u);
  CPE_REQUIRE(status_back.snapshot_digest == status.snapshot_digest);
  CPE_REQUIRE(status_back.transition_chain_head == status.transition_chain_head);
  CPE_REQUIRE(status_back.recovery_outcome == status.recovery_outcome);
  CPE_REQUIRE(status_back.open_mode == status.open_mode);
  samples.push_back(sample("status response", detail::encode_status(status), detail::decode_status));

  detail::HistoryResponsePayload history;
  history.page.total_count = 81;
  history.page.first_retained = 82;
  history.page.trimmed_count = 83;
  history.page.anchor = cpe_test::digest_of("anchor");
  history.page.chain_head = cpe_test::digest_of("chain head");
  history.records = {transition_data(true, false), transition_data(false, true)};
  const auto history_back = detail::decode_history_response(detail::encode_history_response(history));
  CPE_REQUIRE_EQ(history_back.page.total_count, 81u);
  CPE_REQUIRE_EQ(history_back.page.first_retained, 82u);
  CPE_REQUIRE_EQ(history_back.page.trimmed_count, 83u);
  CPE_REQUIRE(history_back.page.anchor == history.page.anchor);
  CPE_REQUIRE(history_back.page.chain_head == history.page.chain_head);
  CPE_REQUIRE_EQ(history_back.records.size(), 2u);
  CPE_REQUIRE(same_record(history_back.records[0], history.records[0], detail::encode_transition));
  CPE_REQUIRE(same_record(history_back.records[1], history.records[1], detail::encode_transition));
  samples.push_back(
      sample("history response", detail::encode_history_response(history), detail::decode_history_response));

  detail::RevocationsResponsePayload revocations;
  revocations.page = history.page;
  revocations.records = {revocation_data(true, false, false), revocation_data(false, true, true)};
  const auto revocations_back =
      detail::decode_revocations_response(detail::encode_revocations_response(revocations));
  CPE_REQUIRE_EQ(revocations_back.page.total_count, 81u);
  CPE_REQUIRE_EQ(revocations_back.page.first_retained, 82u);
  CPE_REQUIRE_EQ(revocations_back.page.trimmed_count, 83u);
  CPE_REQUIRE(revocations_back.page.anchor == history.page.anchor);
  CPE_REQUIRE(revocations_back.page.chain_head == history.page.chain_head);
  CPE_REQUIRE_EQ(revocations_back.records.size(), 2u);
  CPE_REQUIRE(same_record(revocations_back.records[0], revocations.records[0], detail::encode_revocation));
  CPE_REQUIRE(same_record(revocations_back.records[1], revocations.records[1], detail::encode_revocation));
  samples.push_back(sample("revocations response", detail::encode_revocations_response(revocations),
                           detail::decode_revocations_response));

  detail::ControllersResponsePayload controllers;
  controllers.total_count = 91;
  controllers.records = {controller_data(false, 0, false),
                         controller_data(true, detail::max_superseded_incarnations, true)};
  const auto controllers_back =
      detail::decode_controllers_response(detail::encode_controllers_response(controllers));
  CPE_REQUIRE_EQ(controllers_back.total_count, 91u);
  CPE_REQUIRE_EQ(controllers_back.records.size(), 2u);
  CPE_REQUIRE(same_record(controllers_back.records[0], controllers.records[0], detail::encode_controller));
  CPE_REQUIRE(same_record(controllers_back.records[1], controllers.records[1], detail::encode_controller));
  samples.push_back(sample("controllers response", detail::encode_controllers_response(controllers),
                           detail::decode_controllers_response));

  detail::GrantsResponsePayload grants;
  grants.total_count = 92;
  grants.epoch = 93;
  grants.records = {grant_data(11, {}, false, false), grant_data(12, {"facility.a"}, true, true)};
  const auto grants_back = detail::decode_grants_response(detail::encode_grants_response(grants));
  CPE_REQUIRE_EQ(grants_back.total_count, 92u);
  CPE_REQUIRE_EQ(grants_back.epoch, 93u);
  CPE_REQUIRE_EQ(grants_back.records.size(), 2u);
  CPE_REQUIRE(same_record(grants_back.records[0], grants.records[0], detail::encode_grant));
  CPE_REQUIRE(same_record(grants_back.records[1], grants.records[1], detail::encode_grant));
  samples.push_back(sample("grants response", detail::encode_grants_response(grants), detail::decode_grants_response));
  return samples;
}

std::vector<Sample> all_samples() {
  std::vector<Sample> samples = request_samples();
  for (Sample& response : response_samples()) {
    samples.push_back(std::move(response));
  }
  return samples;
}

}  // namespace

// ---------------------------------------------------------------------------
// The codecs alone
// ---------------------------------------------------------------------------

CPE_TEST(contract_wire, every_request_comes_back_field_by_field) { CPE_REQUIRE(!request_samples().empty()); }

CPE_TEST(contract_wire, every_answer_comes_back_field_by_field) { CPE_REQUIRE(!response_samples().empty()); }

CPE_TEST(contract_wire, a_payload_cut_anywhere_or_with_bytes_behind_it_is_refused) {
  for (const Sample& entry : all_samples()) {
    CPE_REQUIRE_NO_THROW(entry.decode(entry.bytes));
    // The long samples are cut at a few hundred places, the short ones at every byte.
    const std::size_t step = entry.bytes.size() > 2000 ? 61 : 1;
    for (std::size_t length = 0; length < entry.bytes.size(); length += step) {
      bool refused = false;
      try {
        entry.decode(std::span<const std::byte>(entry.bytes).first(length));
      } catch (const EpochError&) {
        refused = true;
      }
      CPE_REQUIRE_MSG(refused, entry.name + " was accepted with " + std::to_string(length) + " of " +
                                   std::to_string(entry.bytes.size()) + " bytes");
    }
    for (const std::byte extra : {std::byte{0}, std::byte{1}, std::byte{0xFF}}) {
      Payload longer = entry.bytes;
      longer.push_back(extra);
      bool refused = false;
      try {
        entry.decode(longer);
      } catch (const EpochError& error) {
        refused = error.code() == ErrorCode::TrailingBytes;
      }
      CPE_REQUIRE_MSG(refused, entry.name + " was accepted with a byte behind its end");
    }
  }
}

CPE_TEST(contract_wire, a_changed_byte_is_refused_or_read_but_never_anything_else) {
  for (const Sample& entry : all_samples()) {
    const std::size_t step = entry.bytes.size() > 2000 ? 37 : 1;
    for (std::size_t position = 0; position < entry.bytes.size(); position += step) {
      for (const unsigned int mask : {0x01u, 0x20u, 0x80u, 0xFFu}) {
        Payload changed = entry.bytes;
        changed[position] ^= static_cast<std::byte>(mask);
        try {
          entry.decode(changed);
        } catch (const EpochError&) {
          continue;
        } catch (const std::exception& error) {
          CPE_REQUIRE_MSG(false, entry.name + " byte " + std::to_string(position) + ": " + error.what());
        }
      }
    }
  }
}

CPE_TEST(contract_wire, a_count_above_its_bound_is_refused_before_a_record_is_read) {
  const auto count_behind = [](std::size_t bytes_before, std::uint32_t count) {
    CanonicalWriter writer(4096);
    writer.raw(Payload(bytes_before, std::byte{1}));
    writer.u32(count);
    return writer.take();
  };
  for (const std::uint32_t count : {static_cast<std::uint32_t>(max_page_size) + 1u, 0xFFFFFFFFu}) {
    CPE_REQUIRE_THROWS_CODE((void)detail::decode_history_response(count_behind(24 + 64, count)),
                            ErrorCode::FrameTooLarge);
    CPE_REQUIRE_THROWS_CODE((void)detail::decode_revocations_response(count_behind(24 + 64, count)),
                            ErrorCode::FrameTooLarge);
    CPE_REQUIRE_THROWS_CODE((void)detail::decode_controllers_response(count_behind(8, count)),
                            ErrorCode::FrameTooLarge);
    CPE_REQUIRE_THROWS_CODE((void)detail::decode_grants_response(count_behind(16, count)), ErrorCode::FrameTooLarge);
  }
}

CPE_TEST(contract_wire, every_error_code_crosses_with_its_whole_detail) {
  const std::string detail_text(4000, 'x');
  std::size_t codes = 0;
  for (std::uint32_t number = 0; number < 2000; ++number) {
    const auto code = static_cast<ErrorCode>(number);
    const Result<ErrorCode> known = parse_error_code(error_token(code));
    if (!known.has_value() || known.value() != code) {
      continue;
    }
    ++codes;
    const detail::ErrorPayload error = detail::decode_error(detail::encode_error({code, detail_text}));
    CPE_REQUIRE(error.code == code);
    CPE_REQUIRE_EQ(error.detail, detail_text);
    CPE_REQUIRE_EQ(Explanation(error.code, error.detail).retryable(), error_retryable(code));

    const detail::ValidationPayload refused =
        detail::decode_validation(detail::encode_validation({false, code, detail_text}));
    CPE_REQUIRE(!refused.accepted);
    CPE_REQUIRE(refused.code == code);
    CPE_REQUIRE_EQ(refused.detail, detail_text);
  }
  CPE_REQUIRE_MSG(codes > 80, "only " + std::to_string(codes) + " codes have a token that reads back");
}

CPE_TEST(contract_wire, full_pages_with_the_longest_texts_fit_into_a_frame) {
  detail::HistoryResponsePayload history;
  detail::RevocationsResponsePayload revocations;
  detail::ControllersResponsePayload controllers;
  const detail::ProvenanceData longest =
      detail::to_data(provenance_with(ProvenanceSourceKind::Import, true, max_identifier_length), kLargest, kLargest);
  for (std::size_t index = 0; index < max_page_size; ++index) {
    detail::TransitionData transition = transition_data(false, true);
    transition.committed_by = name_of("t", max_identifier_length);
    transition.provenance = longest;
    history.records.push_back(transition);
    detail::RevocationData revocation = revocation_data(true, true, true);
    revocation.controller = name_of("r", max_identifier_length);
    revocation.issued_by = name_of("i", max_identifier_length);
    revocation.provenance = longest;
    revocations.records.push_back(revocation);
    detail::ControllerData controller = controller_data(true, detail::max_superseded_incarnations, true);
    controller.controller = name_of("c", max_identifier_length);
    controller.latest_registration_provenance = longest;
    controllers.records.push_back(controller);
  }
  CPE_REQUIRE_EQ(detail::decode_history_response(detail::encode_history_response(history)).records.size(),
                 max_page_size);
  CPE_REQUIRE_EQ(detail::decode_revocations_response(detail::encode_revocations_response(revocations)).records.size(),
                 max_page_size);
  CPE_REQUIRE_EQ(detail::decode_controllers_response(detail::encode_controllers_response(controllers)).records.size(),
                 max_page_size);

  detail::StatusPayload status;
  status.domain = name_of("d", max_identifier_length);
  status.domain_instance = status.epoch = status.generation = kLargest;
  status.authority_root = name_of("r", max_identifier_length);
  status.declared_scopes = long_scopes(max_declared_scopes);
  CPE_REQUIRE(detail::decode_status(detail::encode_status(status)).declared_scopes == status.declared_scopes);
}

CPE_TEST(contract_wire, a_grants_page_above_the_frame_bound_is_a_frame_too_large_not_a_damaged_store) {
  const std::vector<std::string> scopes = long_scopes(max_scopes_per_authority);
  detail::GrantsResponsePayload page;
  page.total_count = max_page_size;
  page.epoch = 1;
  for (std::size_t index = 0; index < max_page_size; ++index) {
    page.records.push_back(grant_data(index + 1, scopes, false, true));
  }
  CPE_REQUIRE_THROWS_CODE((void)detail::encode_grants_response(page), ErrorCode::FrameTooLarge);

  page.records.resize(max_page_size / 2);
  const detail::GrantsResponsePayload half = detail::decode_grants_response(detail::encode_grants_response(page));
  CPE_REQUIRE_EQ(half.records.size(), max_page_size / 2);
  CPE_REQUIRE_EQ(half.total_count, max_page_size);
}

// ---------------------------------------------------------------------------
// A remote consumer beside a local one
// ---------------------------------------------------------------------------

CPE_TEST(contract_wire, a_remote_consumer_reads_what_a_local_one_reads) {
  cpe_test::TestAuthority fixture;
  ControlPlaneEpochAuthority& local = fixture.authority();
  const MutationAuthority root = fixture.root_authority();
  const ControllerRegistration worker = fixture.register_controller("worker-a");
  const ControllerRegistration other = fixture.register_controller("worker-b");
  const AuthorityGrantView grant = fixture.acquire("worker-a", worker.incarnation_id(), {"facility.inventory"}, root);
  const AuthorityGrantView observation = fixture.acquire("worker-b", other.incarnation_id(), {"facility.topology"},
                                                         root, AuthorityClass::Observation);
  RevokeAuthorityRequest revoke;
  revoke.target = RevocationTarget::controller_all(cpe_test::controller_id("worker-b"));
  revoke.authority = root;
  revoke.provenance = cpe_test::provenance_input();
  CPE_REQUIRE(local.revoke_authority(revoke).has_value());

  Runtime runtime(local);
  EpochAuthorityClient remote(runtime.client_options());

  const AuthorityStatus here = local.status();
  const Result<AuthorityStatus> there = remote.status();
  CPE_REQUIRE(there.has_value());
  CPE_REQUIRE_EQ(there.value().to_string(), here.to_string());
  CPE_REQUIRE(there.value().declared_scopes() == here.declared_scopes());
  CPE_REQUIRE(there.value().snapshot_digest() == here.snapshot_digest());

  for (const std::size_t limit : {std::size_t{1}, std::size_t{2}, max_page_size}) {
    CPE_REQUIRE(remote.history({std::nullopt, limit}).value() == local.history({std::nullopt, limit}).value());
    CPE_REQUIRE(remote.revocations({std::nullopt, limit}).value() ==
                local.revocations({std::nullopt, limit}).value());
    CPE_REQUIRE(remote.controllers({cpe_test::controller_id("worker-a"), limit}).value() ==
                local.controllers({cpe_test::controller_id("worker-a"), limit}).value());
    CPE_REQUIRE(remote.grants({GrantId::from_trusted(2), limit}).value() ==
                local.grants({GrantId::from_trusted(2), limit}).value());
  }

  for (const std::string scope : {"facility.inventory", "facility.topology", "facility.unknown"}) {
    const ScopeName name = cpe_test::scope_name(scope);
    const ValidationOutcome mutation = local.validate_mutation(*grant.mutation_authority(), name);
    const ValidationOutcome remote_mutation = remote.validate_mutation(*grant.mutation_authority(), name);
    CPE_REQUIRE_EQ(remote_mutation.accepted(), mutation.accepted());
    CPE_REQUIRE_EQ(remote_mutation.to_string(), mutation.to_string());
    const ValidationOutcome observed = local.validate_observation(*observation.observation_authority(), name);
    const ValidationOutcome remote_observed = remote.validate_observation(*observation.observation_authority(), name);
    CPE_REQUIRE_EQ(remote_observed.accepted(), observed.accepted());
    CPE_REQUIRE_EQ(remote_observed.to_string(), observed.to_string());
  }

  for (const std::uint64_t epoch : {std::uint64_t{1}, std::uint64_t{9}}) {
    for (const ControllerRegistration* producer : {&worker, &other}) {
      const auto claim = RecoveredStateClaim::create(
          cpe_test::domain_id(), Epoch::from_trusted(epoch), producer->controller(), producer->incarnation_id(),
          cpe_test::scope_name("facility.inventory"), cpe_test::digest_of("state"));
      CPE_REQUIRE(claim.has_value());
      CPE_REQUIRE(remote.qualify_recovered_state(claim.value()).value() ==
                  local.qualify_recovered_state(claim.value()).value());
    }
  }
}

CPE_TEST(contract_wire, an_unset_cursor_reads_from_the_lowest_for_a_remote_consumer_too) {
  cpe_test::TestAuthority fixture;
  ControlPlaneEpochAuthority& local = fixture.authority();
  Runtime runtime(local);
  EpochAuthorityClient remote(runtime.client_options());

  const HistoryQuery history{TransitionSequence{}, max_page_size};
  CPE_REQUIRE_EQ(local.history(history).value().records().size(), 1u);
  const Result<EpochHistoryPage> remote_history = remote.history(history);
  CPE_REQUIRE_MSG(remote_history.has_value(), remote_history.rejection().to_string());
  CPE_REQUIRE(remote_history.value() == local.history(history).value());

  const RevocationQuery revocations{RevocationSequence{}, max_page_size};
  const Result<RevocationPage> remote_revocations = remote.revocations(revocations);
  CPE_REQUIRE_MSG(remote_revocations.has_value(), remote_revocations.rejection().to_string());
  CPE_REQUIRE(remote_revocations.value() == local.revocations(revocations).value());

  const GrantQuery grants{GrantId{}, max_page_size};
  const Result<GrantPage> remote_grants = remote.grants(grants);
  CPE_REQUIRE_MSG(remote_grants.has_value(), remote_grants.rejection().to_string());
  CPE_REQUIRE(remote_grants.value() == local.grants(grants).value());

  const ControllerQuery controllers{ControllerId{}, max_page_size};
  const Result<ControllerPage> remote_controllers = remote.controllers(controllers);
  CPE_REQUIRE_MSG(remote_controllers.has_value(), remote_controllers.rejection().to_string());
  CPE_REQUIRE(remote_controllers.value() == local.controllers(controllers).value());
}

CPE_TEST(contract_wire, a_page_limit_outside_its_bounds_is_refused_with_the_same_explanation_remotely) {
  cpe_test::TestAuthority fixture;
  ControlPlaneEpochAuthority& local = fixture.authority();
  Runtime runtime(local);
  EpochAuthorityClient remote(runtime.client_options());
  for (const std::size_t limit : {max_page_size + 1, std::size_t{0}}) {
    CPE_REQUIRE_EQ(remote.history({std::nullopt, limit}).rejection().to_string(),
                   local.history({std::nullopt, limit}).rejection().to_string());
    CPE_REQUIRE_EQ(remote.revocations({std::nullopt, limit}).rejection().to_string(),
                   local.revocations({std::nullopt, limit}).rejection().to_string());
    CPE_REQUIRE_EQ(remote.controllers({std::nullopt, limit}).rejection().to_string(),
                   local.controllers({std::nullopt, limit}).rejection().to_string());
    CPE_REQUIRE_EQ(remote.grants({std::nullopt, limit}).rejection().to_string(),
                   local.grants({std::nullopt, limit}).rejection().to_string());
  }
  CPE_REQUIRE(remote.status().has_value());
}

CPE_TEST(contract_wire, a_remote_command_without_provenance_is_answered_with_a_rejection) {
  cpe_test::TestAuthority fixture;
  const MutationAuthority root = fixture.root_authority();
  const ControllerRegistration worker = fixture.register_controller("worker-a");
  const std::string before = fixture.authority().status().to_string();
  Runtime runtime(fixture.authority());
  EpochAuthorityClient remote(runtime.client_options());

  RegisterControllerRequest registration;
  registration.controller = cpe_test::controller_id("worker-b");
  AcquireAuthorityRequest acquire;
  acquire.controller = worker.controller();
  acquire.incarnation = worker.incarnation_id();
  acquire.scopes = cpe_test::scope_set({"facility.inventory"});
  acquire.sponsor = root;
  AdvanceEpochRequest advance;
  advance.expected_current = Epoch::initial();
  advance.authority = root;
  RevokeAuthorityRequest revoke;
  revoke.target = RevocationTarget::controller_all(worker.controller());
  revoke.authority = root;

  std::string thrown;
  try {
    CPE_REQUIRE(!remote.register_controller(registration).has_value());
    CPE_REQUIRE(!remote.acquire_authority(acquire).has_value());
    CPE_REQUIRE(!remote.advance_epoch(advance).has_value());
    CPE_REQUIRE(!remote.revoke_authority(revoke).has_value());
  } catch (const EpochError& error) {
    thrown = error.explanation().to_string();
  }
  CPE_REQUIRE_MSG(thrown.empty(), "an expected refusal was thrown: " + thrown);
  CPE_REQUIRE_EQ(fixture.authority().status().to_string(), before);
}

CPE_TEST(contract_wire, a_token_text_as_long_as_the_frame_is_answered_and_the_session_stays) {
  cpe_test::TestAuthority fixture;
  Runtime runtime(fixture.authority());
  RawPeer peer(runtime.port());

  // The class field takes the whole frame; a refusal that quotes it does not fit.
  const auto token_of = [](std::size_t size) {
    const std::string start = "cpe1:";
    const std::string end = ":a:1:b:c:1:-:d";
    return start + std::string(size - start.size() - end.size(), 'x') + end;
  };
  CanonicalWriter advance(max_frame_payload_bytes);
  advance.u64(1);
  advance.text(token_of(max_frame_payload_bytes - 12));
  const std::optional<Frame> refused = peer.ask(MessageType::AdvanceEpochRequest, advance.take());
  CPE_REQUIRE_MSG(refused.has_value(), "the runtime closed the connection instead of answering");
  CPE_REQUIRE(refused->header().type == MessageType::ErrorResponse);
  CPE_REQUIRE(detail::decode_error(refused->payload()).code == ErrorCode::TokenMalformed);

  CanonicalWriter validate(max_frame_payload_bytes);
  validate.text(token_of(max_frame_payload_bytes - 26));
  validate.text("facility.inventory");
  const std::optional<Frame> outcome = peer.ask(MessageType::ValidateMutationRequest, validate.take());
  CPE_REQUIRE(outcome.has_value());
  CPE_REQUIRE(outcome->header().type == MessageType::ValidateMutationResponse);
  CPE_REQUIRE(detail::decode_validation(outcome->payload()).code == ErrorCode::TokenMalformed);

  const std::optional<Frame> status = peer.ask(MessageType::StatusRequest, Payload{});
  CPE_REQUIRE(status.has_value());
  CPE_REQUIRE(status->header().type == MessageType::StatusResponse);
}
