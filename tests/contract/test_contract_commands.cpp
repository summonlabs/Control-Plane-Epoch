// Control Plane Epoch 1.0.0 - Summon Software Labs
// Contract: every command and query of one authority. What is refused changes
// nothing, what is accepted can be read back by the next process, and a retry is
// answered with the outcome that was recorded.

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "test_harness.hpp"
#include "test_support.hpp"

#include "fault.hpp"
#include "image.hpp"
#include "records.hpp"

namespace {

using namespace dccp::epoch;
using cpe_test::controller_id;
using cpe_test::domain_id;
using cpe_test::Failure;
using cpe_test::provenance_input;
using cpe_test::scope_name;
using cpe_test::scope_set;
using cpe_test::TestAuthority;

const std::vector<std::string> kAdministrative{"authority.grant", "authority.revoke", "epoch.advance"};

[[nodiscard]] ControllerIncarnationId incarnation(const std::string& controller, std::uint64_t number) {
  return ControllerIncarnationId::derive(domain_id(), controller_id(controller), IncarnationNumber::from_trusted(number));
}

[[nodiscard]] IdempotencyKey key_of(const std::string& controller, std::uint64_t number, std::uint64_t sequence) {
  return IdempotencyKey::create(controller_id(controller), incarnation(controller, number),
                                OperationSequence::from_trusted(sequence))
      .value();
}

[[nodiscard]] RegisterControllerRequest registration(const std::string& controller,
                                                     std::optional<IdempotencyKey> key = std::nullopt) {
  RegisterControllerRequest request;
  request.controller = controller_id(controller);
  request.provenance = provenance_input(controller, ProvenanceSourceKind::Controller);
  request.idempotency = std::move(key);
  return request;
}

[[nodiscard]] AcquireAuthorityRequest acquisition(const std::string& controller, std::uint64_t number,
                                                  const std::vector<std::string>& scopes,
                                                  std::optional<MutationAuthority> sponsor,
                                                  AuthorityClass authority_class = AuthorityClass::Mutation) {
  AcquireAuthorityRequest request;
  request.authority_class = authority_class;
  request.controller = controller_id(controller);
  request.incarnation = incarnation(controller, number);
  request.scopes = scope_set(scopes);
  request.sponsor = std::move(sponsor);
  request.provenance = provenance_input(controller, ProvenanceSourceKind::Controller);
  return request;
}

[[nodiscard]] AdvanceEpochRequest advancement(std::uint64_t expected, const MutationAuthority& authority) {
  AdvanceEpochRequest request;
  request.expected_current = Epoch::from_trusted(expected);
  request.authority = authority;
  request.reason = EpochTransitionReason::OperatorRequest;
  request.provenance = provenance_input("operator");
  return request;
}

[[nodiscard]] RevokeAuthorityRequest revocation(RevocationTarget target, const MutationAuthority& authority) {
  RevokeAuthorityRequest request;
  request.target = std::move(target);
  request.authority = authority;
  request.reason = RevocationReason::OperatorRequest;
  request.provenance = provenance_input("operator");
  return request;
}

[[nodiscard]] RevocationTarget through(const std::string& controller, std::uint64_t number) {
  return RevocationTarget::controller_through(controller_id(controller), IncarnationNumber::from_trusted(number));
}

[[nodiscard]] std::string bytes_of(const std::filesystem::path& path) {
  std::ifstream stream(path, std::ios::binary);
  std::ostringstream content;
  content << stream.rdbuf();
  return content.str();
}

/// Everything an observer can see, on disk and through the API.
[[nodiscard]] std::string state_of(TestAuthority& fixture) {
  return fixture.authority().status().to_string() + fixture.authority().accounting().to_string() +
         bytes_of(fixture.file(std::string(StoreLayout::snapshot_file))) +
         bytes_of(fixture.file(std::string(StoreLayout::previous_snapshot_file))) +
         bytes_of(fixture.file(std::string(StoreLayout::floor_file)));
}

/// The command is refused with this code, twice in the same words, and leaves no trace.
template <class Command>
void require_refused(TestAuthority& fixture, Command command, ErrorCode code, const std::string& what) {
  const std::string before = state_of(fixture);
  const auto first = command();
  CPE_REQUIRE_MSG(!first.has_value(), what + " was accepted");
  CPE_REQUIRE_MSG(first.rejection().code() == code,
                  what + " was refused with " + std::string(error_token(first.rejection().code())) + " instead of " +
                      std::string(error_token(code)));
  const auto second = command();
  CPE_REQUIRE_MSG(!second.has_value() && second.rejection().to_string() == first.rejection().to_string(),
                  what + " was not refused in the same words again");
  CPE_REQUIRE_MSG(state_of(fixture) == before, what + " was refused but changed something");
}

[[nodiscard]] detail::AuthorityImage read_image(const TestAuthority& fixture) {
  const std::string text = bytes_of(fixture.file(std::string(StoreLayout::snapshot_file)));
  const std::span<const std::byte> bytes(reinterpret_cast<const std::byte*>(text.data()), text.size());
  const detail::FileEnvelope envelope =
      detail::decode_envelope(bytes, max_snapshot_bytes + detail::envelope_header_bytes);
  return detail::decode_image(envelope.payload, detail::default_image_limits());
}

void write_envelope(const std::filesystem::path& path, const detail::AuthorityImage& image,
                    std::vector<std::byte> payload) {
  detail::FileEnvelope envelope;
  envelope.generation = image.durable_generation;
  envelope.epoch = image.epoch;
  envelope.payload = std::move(payload);
  const std::vector<std::byte> bytes =
      detail::encode_envelope(envelope, max_snapshot_bytes + detail::envelope_header_bytes);
  std::ofstream stream(path, std::ios::binary | std::ios::trunc);
  stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  if (!stream.flush()) {
    throw Failure("could not write " + path.filename().string());
  }
}

/// Replaces the live generation by a changed one that its reader accepts, as if
/// the store had been in use for a very long time.
void rewrite(TestAuthority& fixture, const std::function<void(detail::AuthorityImage&)>& change) {
  detail::AuthorityImage image = read_image(fixture);
  fixture.close();
  change(image);
  std::vector<std::byte> payload = detail::encode_image(image, detail::default_image_limits());
  detail::FloorData floor;
  floor.domain = image.domain;
  floor.domain_instance = image.domain_instance;
  floor.epoch = image.epoch;
  floor.generation = image.durable_generation;
  floor.snapshot_digest = sha256(std::span<const std::byte>(payload));
  write_envelope(fixture.file(std::string(StoreLayout::snapshot_file)), image, std::move(payload));
  write_envelope(fixture.file(std::string(StoreLayout::floor_file)), image, detail::encode_floor(floor));
  fixture.reopen();
}

[[nodiscard]] std::string token_text(const AuthorityGrantView& view) {
  return view.mutation_authority().has_value() ? view.mutation_authority()->to_string()
                                               : view.observation_authority()->to_string();
}

/// The recorded grant: record, digests, provenance and token.
[[nodiscard]] std::string text_of(const AuthorityGrantView& view) {
  return view.record().to_string() + view.record().provenance().to_string() + view.record().record_digest().to_hex() +
         token_text(view);
}

[[nodiscard]] std::string text_of(const EpochTransitionRecord& record) {
  return record.to_string() + record.provenance().to_string() + record.previous_record_digest().to_hex() +
         record.record_digest().to_hex();
}

[[nodiscard]] RecoveryQualification qualify(TestAuthority& fixture, std::uint64_t epoch, const std::string& controller,
                                            std::uint64_t number, const std::string& scope) {
  const RecoveredStateClaim claim =
      RecoveredStateClaim::create(domain_id(), Epoch::from_trusted(epoch), controller_id(controller),
                                  incarnation(controller, number), scope_name(scope), sha256(std::string_view("state")))
          .value();
  return fixture.authority().qualify_recovered_state(claim).value();
}

}  // namespace

// ---------------------------------------------------------------------------
// Revocation
// ---------------------------------------------------------------------------

CPE_TEST(contract_commands, a_registration_below_the_fence_is_recorded_as_revoked) {
  TestAuthority fixture;
  const MutationAuthority root = fixture.root_authority();
  (void)fixture.register_controller("worker");
  CPE_REQUIRE(fixture.authority().revoke_authority(revocation(through("worker", 3), root)).has_value());

  // Incarnations 2 and 3 are covered by the fence that is already in force.
  for (std::uint64_t number = 2; number <= 3; ++number) {
    CPE_REQUIRE_EQ(fixture.register_controller("worker").incarnation_number().value(), number);
    const ControllerRecord record = fixture.authority().controller_record(controller_id("worker")).value();
    CPE_REQUIRE_EQ(record.incarnation_state(), IncarnationState::Revoked);
    CPE_REQUIRE(!record.is_authoritative_incarnation());
    require_refused(
        fixture,
        [&] { return fixture.authority().acquire_authority(acquisition("worker", number, {"facility.inventory"}, root)); },
        ErrorCode::AuthorityRevoked, "an acquisition below the fence");
    CPE_REQUIRE(qualify(fixture, 1, "worker", number, "facility.inventory").verdict() ==
                RecoveredStateVerdict::Superseded);
  }

  // Incarnation 4 is above it.
  (void)fixture.register_controller("worker");
  fixture.reopen();
  const ControllerRecord above = fixture.authority().controller_record(controller_id("worker")).value();
  CPE_REQUIRE_EQ(above.incarnation_state(), IncarnationState::Current);
  CPE_REQUIRE_EQ(above.revocation_through_incarnation()->value(), std::uint64_t{3});
  CPE_REQUIRE(
      fixture.authority().acquire_authority(acquisition("worker", 4, {"facility.inventory"}, root)).has_value());
}

CPE_TEST(contract_commands, a_revocation_through_an_unset_incarnation_is_refused) {
  TestAuthority fixture;
  const MutationAuthority root = fixture.root_authority();
  (void)fixture.register_controller("worker");
  const auto outcome = fixture.authority().revoke_authority(
      revocation(RevocationTarget::controller_through(controller_id("worker"), IncarnationNumber{}), root));
  CPE_REQUIRE_NO_THROW(fixture.reopen());
  CPE_REQUIRE(!outcome.has_value());
  CPE_REQUIRE_EQ(outcome.rejection().code(), ErrorCode::InvalidArgument);
  CPE_REQUIRE_EQ(fixture.authority().status().revocation_count(), std::uint64_t{0});
}

CPE_TEST(contract_commands, a_revocation_names_what_it_fenced_and_no_grant_of_an_earlier_epoch) {
  TestAuthority fixture;
  MutationAuthority root = fixture.root_authority();
  (void)fixture.register_controller("worker");
  const AuthorityGrantView first = fixture.acquire("worker", incarnation("worker", 1), {"facility.inventory"}, root);
  const AuthorityGrantView second =
      fixture.acquire("worker", incarnation("worker", 1), {"facility.inventory"}, root, AuthorityClass::Observation);
  CPE_REQUIRE(first.record().id() != second.record().id());

  const RevocationRecord one =
      fixture.authority()
          .revoke_authority(revocation(RevocationTarget::grant(first.record().id(), controller_id("worker")), root))
          .value();
  CPE_REQUIRE_EQ(one.fenced_grant_count(), std::uint64_t{1});
  const RevocationRecord all =
      fixture.authority()
          .revoke_authority(revocation(RevocationTarget::controller_all(controller_id("worker")), root))
          .value();
  CPE_REQUIRE_EQ(all.fenced_grant_count(), std::uint64_t{1});
  CPE_REQUIRE_EQ(all.through_incarnation()->value(), std::uint64_t{1});
  const AuthorityGrantRecord revoked_first = fixture.authority().grant_record(first.record().id()).value();
  const AuthorityGrantRecord revoked_second = fixture.authority().grant_record(second.record().id()).value();
  CPE_REQUIRE_EQ(revoked_first.revoked_by_sequence()->value(), std::uint64_t{1});
  CPE_REQUIRE_EQ(revoked_second.revoked_by_sequence()->value(), std::uint64_t{2});

  CPE_REQUIRE(fixture.authority().advance_epoch(advancement(1, root)).has_value());
  root = fixture.root_authority();
  require_refused(
      fixture,
      [&] {
        return fixture.authority().revoke_authority(
            revocation(RevocationTarget::grant(first.record().id(), controller_id("worker")), root));
      },
      ErrorCode::RevocationUnknownTarget, "a revocation of a grant of the epoch before");
}

// ---------------------------------------------------------------------------
// Values outside their vocabulary
// ---------------------------------------------------------------------------

CPE_TEST(contract_commands, a_transition_reason_outside_its_vocabulary_is_refused) {
  for (const std::uint32_t value : {0u, 6u, 77u}) {
    TestAuthority fixture;
    const MutationAuthority root = fixture.root_authority();
    AdvanceEpochRequest request = advancement(1, root);
    request.reason = static_cast<EpochTransitionReason>(value);
    const auto outcome = fixture.authority().advance_epoch(request);
    CPE_REQUIRE_NO_THROW(fixture.reopen());
    CPE_REQUIRE(!outcome.has_value());
    CPE_REQUIRE_EQ(outcome.rejection().code(), ErrorCode::InvalidArgument);
    CPE_REQUIRE_EQ(fixture.authority().current_epoch().value(), std::uint64_t{1});
  }
}

CPE_TEST(contract_commands, a_revocation_reason_outside_its_vocabulary_is_refused) {
  for (const std::uint32_t value : {0u, 7u, 77u}) {
    TestAuthority fixture;
    const MutationAuthority root = fixture.root_authority();
    (void)fixture.register_controller("worker");
    RevokeAuthorityRequest request = revocation(through("worker", 1), root);
    request.reason = static_cast<RevocationReason>(value);
    const auto outcome = fixture.authority().revoke_authority(request);
    CPE_REQUIRE_NO_THROW(fixture.reopen());
    CPE_REQUIRE(!outcome.has_value());
    CPE_REQUIRE_EQ(outcome.rejection().code(), ErrorCode::InvalidArgument);
    CPE_REQUIRE_EQ(fixture.authority().status().revocation_count(), std::uint64_t{0});
  }
}

namespace {

void require_provenance_refused(const Result<ProvenanceInput>& input) {
  if (!input.has_value()) {
    return;  // refused before it can be part of a command
  }
  TestAuthority fixture;
  RegisterControllerRequest request = registration("worker");
  request.provenance = input.value();
  const auto outcome = fixture.authority().register_controller(request);
  CPE_REQUIRE_NO_THROW(fixture.reopen());
  CPE_REQUIRE(!outcome.has_value());
  CPE_REQUIRE_EQ(fixture.authority().status().controller_count(), std::uint64_t{1});
}

}  // namespace

CPE_TEST(contract_commands, a_provenance_kind_outside_its_vocabulary_is_refused) {
  const ProvenanceSourceId source = ProvenanceSourceId::parse("operator", "source").value();
  require_provenance_refused(ProvenanceInput::create(static_cast<ProvenanceSourceKind>(0), source, std::nullopt, ""));
  require_provenance_refused(ProvenanceInput::create(static_cast<ProvenanceSourceKind>(99), source, std::nullopt, ""));
}

CPE_TEST(contract_commands, an_empty_external_reference_is_refused) {
  const ProvenanceSourceId source = ProvenanceSourceId::parse("operator", "source").value();
  require_provenance_refused(ProvenanceInput::create(ProvenanceSourceKind::Operator, source, ExternalRef{}, ""));
}

CPE_TEST(contract_commands, an_idempotency_key_that_is_not_set_is_refused) {
  TestAuthority fixture;
  const MutationAuthority root = fixture.root_authority();
  CPE_REQUIRE(IdempotencyKey{}.empty());
  const auto registered = fixture.authority().register_controller(registration("worker", IdempotencyKey{}));
  CPE_REQUIRE_NO_THROW(fixture.reopen());
  CPE_REQUIRE(!registered.has_value());
  CPE_REQUIRE_EQ(registered.rejection().code(), ErrorCode::InvalidArgument);

  (void)fixture.register_controller("worker");
  AcquireAuthorityRequest request = acquisition("worker", 1, {"facility.inventory"}, root);
  request.idempotency = IdempotencyKey{};
  require_refused(fixture, [&] { return fixture.authority().acquire_authority(request); }, ErrorCode::InvalidArgument,
                  "an acquisition with an unset key");
}

// ---------------------------------------------------------------------------
// Exhausted counters
// ---------------------------------------------------------------------------

CPE_TEST(contract_commands, an_exhausted_mutation_sequence_refuses_every_command) {
  {
    TestAuthority fixture;
    const MutationAuthority root = fixture.root_authority();
    (void)fixture.register_controller("worker");
    rewrite(fixture, [](detail::AuthorityImage& image) { image.next_mutation_sequence = UINT64_MAX; });
    const auto registered = fixture.authority().register_controller(registration("worker"));
    CPE_REQUIRE_NO_THROW(fixture.reopen());
    CPE_REQUIRE(!registered.has_value());
    CPE_REQUIRE_EQ(registered.rejection().code(), ErrorCode::CounterExhausted);
    require_refused(fixture,
                    [&] { return fixture.authority().acquire_authority(acquisition("worker", 1, {"facility.inventory"}, root)); },
                    ErrorCode::CounterExhausted, "an acquisition without a ledger position");
    require_refused(fixture, [&] { return fixture.authority().advance_epoch(advancement(1, root)); },
                    ErrorCode::CounterExhausted, "an advancement without a ledger position");
    require_refused(fixture, [&] { return fixture.authority().revoke_authority(revocation(through("worker", 1), root)); },
                    ErrorCode::CounterExhausted, "a revocation without a ledger position");
  }
}

CPE_TEST(contract_commands, an_exhausted_grant_identifier_refuses_the_grant) {
  {
    TestAuthority fixture;
    const MutationAuthority root = fixture.root_authority();
    (void)fixture.register_controller("worker");
    rewrite(fixture, [](detail::AuthorityImage& image) { image.next_grant_id = UINT64_MAX; });
    const auto granted = fixture.authority().acquire_authority(acquisition("worker", 1, {"facility.inventory"}, root));
    CPE_REQUIRE_NO_THROW(fixture.reopen());
    CPE_REQUIRE(!granted.has_value());
    CPE_REQUIRE_EQ(granted.rejection().code(), ErrorCode::CounterExhausted);
    CPE_REQUIRE(fixture.authority().register_controller(registration("worker")).has_value());
  }
}

CPE_TEST(contract_commands, the_last_epoch_has_no_successor) {
  TestAuthority fixture;
  rewrite(fixture, [](detail::AuthorityImage& image) {
    image.epoch = UINT64_MAX;
    image.grants.clear();
    detail::ControllerData& root = image.controllers.front();
    root.first_registered_epoch = UINT64_MAX;
    root.latest_registered_epoch = UINT64_MAX;
    root.record_digest = detail::compute_controller_digest(root);
    detail::TransitionData& origin = image.transitions.front();
    origin.new_epoch = UINT64_MAX;
    origin.record_digest = detail::compute_transition_digest(origin);
  });
  const MutationAuthority root = fixture.root_authority();
  require_refused(fixture, [&] { return fixture.authority().advance_epoch(advancement(UINT64_MAX, root)); },
                  ErrorCode::EpochExhausted, "an advancement of the last epoch");
}

// ---------------------------------------------------------------------------
// Idempotency
// ---------------------------------------------------------------------------

CPE_TEST(contract_commands, a_keyed_grant_over_many_long_scope_names_is_recorded_and_replayed) {
  std::vector<std::string> scopes = kAdministrative;
  for (std::size_t index = scopes.size(); index < max_scopes_per_authority; ++index) {
    std::string name = "facility." + std::to_string(100 + index) + ".";
    name.append(max_identifier_length - name.size(), 'x');
    scopes.push_back(name);
  }
  TestAuthority fixture("facility-alpha", "authority-root", scopes);
  const MutationAuthority root = fixture.root_authority();
  (void)fixture.register_controller("worker");
  AcquireAuthorityRequest request = acquisition("worker", 1, scopes, root);
  request.idempotency = key_of("worker", 1, 1);

  std::optional<AuthorityGrantView> granted;
  CPE_REQUIRE_NO_THROW(granted = fixture.authority().acquire_authority(request).value());
  CPE_REQUIRE_EQ(granted->record().scopes().size(), max_scopes_per_authority);
  CPE_REQUIRE(fixture.authority().validate_mutation(*granted->mutation_authority(), scope_name(scopes.back())).accepted());

  for (int round = 0; round < 2; ++round) {
    const std::string before = state_of(fixture);
    const AuthorityGrantView replayed = fixture.authority().acquire_authority(request).value();
    CPE_REQUIRE(replayed.replayed());
    CPE_REQUIRE_EQ(text_of(replayed), text_of(*granted));
    CPE_REQUIRE(state_of(fixture) == before);
    fixture.reopen();
  }
}

CPE_TEST(contract_commands, after_a_restart_the_oldest_outcome_leaves_the_window_first) {
  TestAuthority fixture;
  // The oldest outcome belongs to the key that sorts last, the newest one to the
  // key that sorts first.
  const RegisterControllerRequest oldest = registration("zz-oldest", key_of("zz-oldest", 1, 1));
  const RegisterControllerRequest second = registration("zy-second", key_of("zy-second", 1, 1));
  const RegisterControllerRequest newest = registration("aa-newest", key_of("aa-newest", 1, 1));
  CPE_REQUIRE(fixture.authority().register_controller(oldest).has_value());
  CPE_REQUIRE(fixture.authority().register_controller(second).has_value());

  // Outcomes of a long life in between: registrations of a controller "mm".
  rewrite(fixture, [](detail::AuthorityImage& image) {
    detail::ControllerData controller;
    controller.controller = "mm";
    controller.incarnation_number = 1;
    controller.incarnation_id = incarnation("mm", 1).digest();
    const auto between = std::find_if(image.idempotency.begin(), image.idempotency.end(),
                                      [](const detail::IdempotencyData& entry) { return entry.controller > "mm"; });
    std::vector<detail::IdempotencyData> filler;
    while (image.idempotency.size() + filler.size() + 1 < max_idempotency_records) {
      detail::ProvenanceData provenance;
      provenance.kind = ProvenanceSourceKind::Controller;
      provenance.source = "mm";
      provenance.recorded_epoch = 1;
      provenance.recorded_sequence = image.next_mutation_sequence;
      provenance.record_digest = detail::compute_provenance_digest(provenance);
      detail::CanonicalWriter writer(max_idempotency_blob_bytes);
      detail::encode_registration(writer, detail::RecordFactory::make_registration(controller, provenance));
      detail::IdempotencyData entry;
      entry.controller = "mm";
      entry.incarnation_id = controller.incarnation_id;
      entry.sequence = filler.size() + 1;
      entry.command_digest = sha256(std::string_view("command"));
      entry.result_blob = writer.take();
      filler.push_back(std::move(entry));
      image.next_mutation_sequence += 1;
      image.idempotency_count += 1;
    }
    image.idempotency.insert(between, filler.begin(), filler.end());
  });
  const ControllerRegistration applied = fixture.authority().register_controller(newest).value();
  CPE_REQUIRE(!applied.replayed());
  CPE_REQUIRE_EQ(fixture.authority().accounting().idempotency_records(), std::uint64_t{max_idempotency_records});
  CPE_REQUIRE_EQ(fixture.authority().accounting().idempotency_records_evicted(), std::uint64_t{0});

  // The answer was lost in a restart. One more keyed command of somebody else
  // crosses the bound before the retry arrives.
  fixture.reopen();
  CPE_REQUIRE(fixture.authority().register_controller(registration("other", key_of("other", 1, 1))).has_value());
  CPE_REQUIRE_EQ(fixture.authority().accounting().idempotency_records_evicted(), std::uint64_t{1});
  const ControllerRegistration retried = fixture.authority().register_controller(newest).value();
  CPE_REQUIRE(retried.replayed());
  CPE_REQUIRE_EQ(retried.incarnation_number().value(), std::uint64_t{1});
  CPE_REQUIRE_EQ(fixture.authority().register_controller(second).value().replayed(), true);
  // Only the oldest one is a fresh command again.
  CPE_REQUIRE_EQ(fixture.authority().register_controller(oldest).value().incarnation_number().value(), std::uint64_t{2});
  const AuthorityAccounting accounting = fixture.authority().accounting();
  CPE_REQUIRE_EQ(accounting.idempotency_records() + accounting.idempotency_records_evicted(),
                 fixture.authority().status().idempotency_record_count());
}

CPE_TEST(contract_commands, a_retry_gets_the_first_answer_after_fencing_an_epoch_change_and_a_restart) {
  TestAuthority fixture;
  const MutationAuthority root = fixture.root_authority();
  const RegisterControllerRequest first = registration("worker", key_of("worker", 1, 1));
  const ControllerRegistration registered = fixture.authority().register_controller(first).value();

  AcquireAuthorityRequest grant = acquisition("worker", 1, {"facility.inventory", "epoch.advance"}, root);
  grant.idempotency = key_of("worker", 1, 2);
  const AuthorityGrantView granted = fixture.authority().acquire_authority(grant).value();

  RevokeAuthorityRequest revoke =
      revocation(RevocationTarget::grant(granted.record().id(), controller_id("worker")), root);
  revoke.idempotency = key_of("authority-root", 1, 1);
  const RevocationRecord revoked = fixture.authority().revoke_authority(revoke).value();

  AdvanceEpochRequest advance = advancement(1, root);
  advance.idempotency = key_of("authority-root", 1, 2);
  const EpochTransitionRecord advanced = fixture.authority().advance_epoch(advance).value();
  (void)fixture.register_controller("worker");
  (void)fixture.register_controller("authority-root");

  for (int round = 0; round < 2; ++round) {
    const std::string before = state_of(fixture);
    const ControllerRegistration again = fixture.authority().register_controller(first).value();
    CPE_REQUIRE(again.replayed());
    CPE_REQUIRE_EQ(again.incarnation_id(), registered.incarnation_id());
    CPE_REQUIRE_EQ(again.provenance().to_string(), registered.provenance().to_string());
    // The sponsor is authority, not content: a retry may present another one.
    AcquireAuthorityRequest other_sponsor = grant;
    other_sponsor.sponsor.reset();
    CPE_REQUIRE_EQ(text_of(fixture.authority().acquire_authority(grant).value()), text_of(granted));
    CPE_REQUIRE_EQ(text_of(fixture.authority().acquire_authority(other_sponsor).value()), text_of(granted));
    const RevocationRecord repeated = fixture.authority().revoke_authority(revoke).value();
    CPE_REQUIRE(repeated.replayed());
    CPE_REQUIRE(repeated == revoked);
    CPE_REQUIRE_EQ(repeated.record_digest(), revoked.record_digest());
    CPE_REQUIRE_EQ(text_of(fixture.authority().advance_epoch(advance).value()), text_of(advanced));

    // The same keys with other content.
    RegisterControllerRequest other_note = first;
    other_note.provenance = ProvenanceInput::create(ProvenanceSourceKind::Controller,
                                                    ProvenanceSourceId::parse("worker", "source").value(), std::nullopt,
                                                    "another note")
                                .value();
    CPE_REQUIRE(fixture.authority().register_controller(other_note).code() == ErrorCode::IdempotencyConflict);
    AcquireAuthorityRequest other_class = grant;
    other_class.authority_class = AuthorityClass::Observation;
    CPE_REQUIRE(fixture.authority().acquire_authority(other_class).code() == ErrorCode::IdempotencyConflict);
    RevokeAuthorityRequest other_reason = revoke;
    other_reason.reason = RevocationReason::Decommission;
    CPE_REQUIRE(fixture.authority().revoke_authority(other_reason).code() == ErrorCode::IdempotencyConflict);
    AdvanceEpochRequest other_epoch = advance;
    other_epoch.expected_current = Epoch::from_trusted(2);
    CPE_REQUIRE(fixture.authority().advance_epoch(other_epoch).code() == ErrorCode::IdempotencyConflict);
    // A key that was used for one command names no other command.
    CPE_REQUIRE(fixture.authority().register_controller(registration("worker", grant.idempotency)).code() ==
                ErrorCode::IdempotencyConflict);
    CPE_REQUIRE(state_of(fixture) == before);
    fixture.reopen();
  }
}

CPE_TEST(contract_commands, a_refused_command_does_not_use_up_its_key) {
  TestAuthority fixture;
  (void)fixture.register_controller("worker");
  AcquireAuthorityRequest request = acquisition("worker", 1, {"facility.inventory"}, std::nullopt);
  request.idempotency = key_of("worker", 1, 1);
  require_refused(fixture, [&] { return fixture.authority().acquire_authority(request); }, ErrorCode::SponsorRequired,
                  "an acquisition without a sponsor");
  request.sponsor = fixture.root_authority();
  const AuthorityGrantView granted = fixture.authority().acquire_authority(request).value();
  CPE_REQUIRE(!granted.replayed());
  CPE_REQUIRE_EQ(fixture.authority().accounting().idempotency_records(), std::uint64_t{1});
}

CPE_TEST(contract_commands, a_commit_that_fails_before_publishing_leaves_nothing_in_memory) {
  TestAuthority fixture;
  const MutationAuthority root = fixture.root_authority();
  (void)fixture.register_controller("worker");
  const std::string before = state_of(fixture);
  const DurableCommitReport last = *fixture.authority().last_commit();

  const RegisterControllerRequest keyed = registration("worker", key_of("worker", 2, 1));
  AcquireAuthorityRequest grant = acquisition("worker", 1, {"facility.inventory"}, root);
  grant.idempotency = key_of("worker", 1, 1);
  AdvanceEpochRequest advance = advancement(1, root);
  advance.idempotency = key_of("authority-root", 1, 1);
  RevokeAuthorityRequest revoke = revocation(RevocationTarget::controller_all(controller_id("worker")), root);
  revoke.idempotency = key_of("authority-root", 1, 2);
  for (const detail::DurableFaultPoint point :
       {detail::DurableFaultPoint::AfterTempWrite, detail::DurableFaultPoint::AfterTempVerify}) {
    detail::arm_durable_fault(point);
    CPE_REQUIRE_THROWS_CODE(fixture.authority().register_controller(keyed), ErrorCode::CommitFailed);
    detail::arm_durable_fault(point);
    CPE_REQUIRE_THROWS_CODE(fixture.authority().acquire_authority(grant), ErrorCode::CommitFailed);
    detail::arm_durable_fault(point);
    CPE_REQUIRE_THROWS_CODE(fixture.authority().advance_epoch(advance), ErrorCode::CommitFailed);
    detail::arm_durable_fault(point);
    CPE_REQUIRE_THROWS_CODE(fixture.authority().revoke_authority(revoke), ErrorCode::CommitFailed);
    detail::clear_durable_fault();
    CPE_REQUIRE(state_of(fixture) == before);
    CPE_REQUIRE_EQ(fixture.authority().last_commit()->to_string(), last.to_string());
  }
  // The retries are first attempts.
  CPE_REQUIRE(!fixture.authority().acquire_authority(grant).value().replayed());
  CPE_REQUIRE(!fixture.authority().revoke_authority(revoke).value().replayed());
  CPE_REQUIRE_EQ(fixture.authority().register_controller(keyed).value().incarnation_number().value(), std::uint64_t{2});
  CPE_REQUIRE_EQ(fixture.authority().advance_epoch(advance).value().new_epoch().value(), std::uint64_t{2});
}

// ---------------------------------------------------------------------------
// Authority
// ---------------------------------------------------------------------------

CPE_TEST(contract_commands, sponsor_advancement_and_revocation_climb_the_same_ladder) {
  TestAuthority fixture;
  const MutationAuthority root = fixture.root_authority();
  (void)fixture.register_controller("worker");
  (void)fixture.register_controller("helper");
  const auto admin = [&](const std::string& controller, std::uint64_t number) {
    return *fixture.acquire(controller, incarnation(controller, number), kAdministrative, root).mutation_authority();
  };
  const auto claimed = [&](const std::string& domain, std::uint64_t epoch, const std::string& controller,
                           std::uint64_t number, std::uint64_t grant, const std::vector<std::string>& scopes) {
    return MutationAuthority::from_claims(
        AuthorityClaims::create(domain_id(domain), Epoch::from_trusted(epoch), controller_id(controller),
                                incarnation(controller, number), GrantId::from_trusted(grant), scope_set(scopes))
            .value());
  };
  const MutationAuthority revoked_then_superseded = admin("helper", 1);
  CPE_REQUIRE(fixture.authority()
                  .revoke_authority(revocation(
                      RevocationTarget::grant(revoked_then_superseded.grant(), controller_id("helper")), root))
                  .has_value());
  const MutationAuthority superseded_then_revoked = admin("helper", 1);
  (void)fixture.register_controller("helper");
  CPE_REQUIRE(fixture.authority().revoke_authority(revocation(through("helper", 1), root)).has_value());
  const MutationAuthority plain =
      *fixture.acquire("worker", incarnation("worker", 1), {"facility.inventory"}, root).mutation_authority();
  const AuthorityGrantView observation =
      fixture.acquire("worker", incarnation("worker", 1), kAdministrative, root, AuthorityClass::Observation);

  const std::vector<std::pair<MutationAuthority, ErrorCode>> tokens{
      {claimed("facility-beta", 9, "worker", 1, 9999, kAdministrative), ErrorCode::DomainMismatch},
      {MutationAuthority{}, ErrorCode::DomainMismatch},
      {claimed("facility-alpha", 9, "worker", 1, 9999, kAdministrative), ErrorCode::EpochUnknown},
      {claimed("facility-alpha", 1, "worker", 1, 9999, kAdministrative), ErrorCode::UnknownGrant},
      {claimed("facility-alpha", 1, "helper", 1, observation.record().id().value(), {"facility.topology"}),
       ErrorCode::AuthorityClassMismatch},
      {claimed("facility-alpha", 1, "worker", 1, revoked_then_superseded.grant().value(), kAdministrative),
       ErrorCode::ClaimsMismatch},
      {revoked_then_superseded, ErrorCode::AuthorityRevoked},
      {superseded_then_revoked, ErrorCode::IncarnationSuperseded},
      {plain, ErrorCode::ScopeNotGranted}};
  for (const auto& [token, code] : tokens) {
    const MutationAuthority& presented = token;
    const std::string name(error_token(code));
    CPE_REQUIRE_MSG(fixture.authority().validate_mutation(presented, authority_grant_scope()).code() == code, name);
    require_refused(fixture,
                    [&] {
                      return fixture.authority().acquire_authority(
                          acquisition("worker", 1, {"facility.inventory"}, presented));
                    },
                    code, "a sponsor with " + name);
    require_refused(fixture, [&] { return fixture.authority().advance_epoch(advancement(1, presented)); }, code,
                    "an advancement with " + name);
    // The authority is judged before the target.
    require_refused(fixture, [&] { return fixture.authority().revoke_authority(revocation(through("nobody", 1), presented)); },
                    code, "a revocation with " + name);
    // The expected epoch is judged before the authority.
    require_refused(fixture, [&] { return fixture.authority().advance_epoch(advancement(7, presented)); },
                    ErrorCode::EpochConflict, "an advancement that expects another epoch");
  }
  // Fenced by the epoch, not by its missing grant.
  CPE_REQUIRE(fixture.authority().advance_epoch(advancement(1, root)).has_value());
  require_refused(fixture, [&] { return fixture.authority().advance_epoch(advancement(2, plain)); }, ErrorCode::EpochFenced,
                  "an advancement with a token of the epoch before");
}

CPE_TEST(contract_commands, only_the_root_and_only_for_reserved_scopes_needs_no_sponsor) {
  TestAuthority fixture;
  MutationAuthority root = fixture.root_authority();
  (void)fixture.register_controller("worker");
  const auto refused = [&](AcquireAuthorityRequest request, ErrorCode code, const std::string& what) {
    require_refused(fixture, [&] { return fixture.authority().acquire_authority(request); }, code, what);
  };
  refused(acquisition("authority-root", 1, {"epoch.advance", "facility.inventory"}, std::nullopt),
          ErrorCode::SponsorRequired, "the root with an ordinary scope among the reserved ones");
  refused(acquisition("authority-root", 1, {"facility.inventory"}, std::nullopt), ErrorCode::SponsorRequired,
          "the root with an ordinary scope");
  refused(acquisition("worker", 1, {"epoch.advance"}, std::nullopt), ErrorCode::SponsorRequired,
          "another controller with a reserved scope");
  CPE_REQUIRE(fixture.authority()
                  .acquire_authority(acquisition("authority-root", 1, {"epoch.advance"}, std::nullopt,
                                                 AuthorityClass::Observation))
                  .has_value());

  // The standing right belongs to the incarnation that is current.
  (void)fixture.register_controller("authority-root");
  refused(acquisition("authority-root", 1, kAdministrative, std::nullopt), ErrorCode::IncarnationSuperseded,
          "a superseded incarnation of the root");
  root = fixture.root_authority();
  CPE_REQUIRE(fixture.authority()
                  .revoke_authority(revocation(RevocationTarget::controller_all(controller_id("authority-root")), root))
                  .has_value());
  refused(acquisition("authority-root", 2, kAdministrative, std::nullopt), ErrorCode::AuthorityRevoked,
          "a revoked incarnation of the root");
  (void)fixture.register_controller("authority-root");
  root = fixture.root_authority();
  CPE_REQUIRE(fixture.authority().advance_epoch(advancement(1, root)).has_value());
  root = fixture.root_authority();
  CPE_REQUIRE_EQ(root.epoch().value(), std::uint64_t{2});
}

CPE_TEST(contract_commands, eight_superseded_incarnations_are_told_from_unknown_ones) {
  TestAuthority fixture;
  const MutationAuthority root = fixture.root_authority();
  for (int count = 0; count < 10; ++count) {
    (void)fixture.register_controller("worker");
  }
  fixture.reopen();
  for (std::uint64_t number = 1; number <= 9; ++number) {
    const ErrorCode expected = number == 1 ? ErrorCode::IncarnationUnknown : ErrorCode::IncarnationSuperseded;
    CPE_REQUIRE(fixture.authority().acquire_authority(acquisition("worker", number, {"facility.inventory"}, root)).code() ==
                expected);
    CPE_REQUIRE(qualify(fixture, 1, "worker", number, "facility.inventory").code() ==
                (number == 1 ? ErrorCode::RecoveredRejectedUnknownIncarnation : ErrorCode::RecoveredSuperseded));
  }
}

// ---------------------------------------------------------------------------
// Recovered state
// ---------------------------------------------------------------------------

CPE_TEST(contract_commands, state_of_an_epoch_before_its_incarnation_was_registered_is_rejected) {
  TestAuthority fixture;
  MutationAuthority root = fixture.root_authority();
  (void)fixture.register_controller("worker");
  CPE_REQUIRE(fixture.authority().advance_epoch(advancement(1, root)).has_value());
  root = fixture.root_authority();
  CPE_REQUIRE(qualify(fixture, 1, "worker", 1, "facility.inventory").verdict() == RecoveredStateVerdict::Stale);

  // Incarnation 2 begins in epoch 2: it wrote nothing in epoch 1.
  (void)fixture.register_controller("worker");
  CPE_REQUIRE(qualify(fixture, 1, "worker", 1, "facility.inventory").verdict() == RecoveredStateVerdict::Superseded);
  CPE_REQUIRE(qualify(fixture, 1, "worker", 2, "facility.inventory").code() ==
              ErrorCode::RecoveredRejectedUnknownIncarnation);
  (void)fixture.acquire("worker", incarnation("worker", 2), {"facility.inventory"}, root);
  const RecoveryQualification held = qualify(fixture, 1, "worker", 2, "facility.inventory");
  CPE_REQUIRE(held.verdict() == RecoveredStateVerdict::Rejected);
  CPE_REQUIRE(!held.requires_revalidation() && !held.matching_grant().has_value());
  CPE_REQUIRE(qualify(fixture, 2, "worker", 2, "facility.inventory").usable_as_current());

  // It does survive the next change.
  CPE_REQUIRE(fixture.authority().advance_epoch(advancement(2, root)).has_value());
  root = fixture.root_authority();
  (void)fixture.acquire("worker", incarnation("worker", 2), {"facility.inventory"}, root);
  CPE_REQUIRE(qualify(fixture, 2, "worker", 2, "facility.inventory").verdict() ==
              RecoveredStateVerdict::NeedsReconciliation);
}

// ---------------------------------------------------------------------------
// Queries
// ---------------------------------------------------------------------------

CPE_TEST(contract_commands, pages_join_to_the_whole_ledger_at_every_limit) {
  TestAuthority fixture;
  const MutationAuthority root = fixture.root_authority();
  const std::vector<std::string> registered{"a", "b", "c", "d", "e", "f", "g"};
  for (const std::string& name : registered) {
    (void)fixture.register_controller(name);
    CPE_REQUIRE(fixture.authority().revoke_authority(revocation(through(name, 1), root)).has_value());
  }
  for (const std::size_t limit : {std::size_t{1}, std::size_t{3}, std::size_t{7}, std::size_t{8}, max_page_size}) {
    std::vector<std::string> names;
    ControllerQuery controllers;
    controllers.limit = limit;
    while (true) {
      const ControllerPage page = fixture.authority().controllers(controllers).value();
      CPE_REQUIRE_EQ(page.total_count(), std::uint64_t{8});
      CPE_REQUIRE(page.records().size() <= limit);
      if (page.records().empty()) {
        break;
      }
      for (const ControllerRecord& record : page.records()) {
        names.push_back(record.controller().str());
      }
      controllers.from_controller = controller_id(names.back() + "-");
    }
    CPE_REQUIRE(names == (std::vector<std::string>{"a", "authority-root", "b", "c", "d", "e", "f", "g"}));

    std::uint64_t next = 1;
    while (next <= 7) {
      RevocationQuery revocations;
      revocations.limit = limit;
      revocations.from_sequence = RevocationSequence::from_trusted(next);
      const RevocationPage page = fixture.authority().revocations(revocations).value();
      CPE_REQUIRE_EQ(page.records().size(), std::min<std::size_t>(limit, static_cast<std::size_t>(8 - next)));
      for (const RevocationRecord& record : page.records()) {
        CPE_REQUIRE_EQ(record.sequence().value(), next);
        next += 1;
      }
    }
  }
  RevocationQuery beyond;
  beyond.from_sequence = RevocationSequence::from_trusted(8);
  CPE_REQUIRE(fixture.authority().revocations(beyond).value().records().empty());
}

CPE_TEST(contract_commands, the_revocation_ledger_keeps_4096_records_and_an_anchor) {
  TestAuthority fixture;
  const MutationAuthority root = fixture.root_authority();
  (void)fixture.register_controller("worker");
  const AuthorityGrantView grant = fixture.acquire("worker", incarnation("worker", 1), {"facility.inventory"}, root);
  CPE_REQUIRE(fixture.authority()
                  .revoke_authority(revocation(RevocationTarget::grant(grant.record().id(), controller_id("worker")), root))
                  .has_value());
  rewrite(fixture, [](detail::AuthorityImage& image) {
    while (image.revocations.size() < max_revocation_records) {
      detail::RevocationData record = image.revocations.back();
      record.sequence += 1;
      record.replayed = true;
      record.fenced_grant_count = 0;
      record.previous_record_digest = image.revocations.back().record_digest;
      record.provenance.recorded_sequence = image.next_mutation_sequence;
      record.provenance.record_digest = detail::compute_provenance_digest(record.provenance);
      record.record_digest = detail::compute_revocation_digest(record);
      image.revocations.push_back(std::move(record));
      image.revocation_count += 1;
      image.next_mutation_sequence += 1;
    }
  });
  CPE_REQUIRE_EQ(fixture.authority().accounting().revocation_records_trimmed(), std::uint64_t{0});
  const Sha256Digest first = fixture.authority().revocations(RevocationQuery{}).value().records().front().record_digest();

  const RevocationRecord added = fixture.authority().revoke_authority(revocation(through("worker", 1), root)).value();
  CPE_REQUIRE_EQ(added.sequence().value(), std::uint64_t{max_revocation_records + 1});
  for (int round = 0; round < 2; ++round) {
    const AuthorityAccounting accounting = fixture.authority().accounting();
    CPE_REQUIRE_EQ(accounting.revocation_records_retained(), std::uint64_t{max_revocation_records});
    CPE_REQUIRE_EQ(accounting.revocation_records_trimmed(), std::uint64_t{1});
    const RevocationPage page = fixture.authority().revocations(RevocationQuery{}).value();
    CPE_REQUIRE_EQ(page.first_retained_sequence(), std::uint64_t{2});
    CPE_REQUIRE_EQ(page.total_count(), std::uint64_t{max_revocation_records + 1});
    CPE_REQUIRE_EQ(page.records().front().previous_record_digest(), first);
    CPE_REQUIRE_EQ(page.chain_head(), added.record_digest());
    // The grant names a revocation whose record is gone, and stays revoked.
    CPE_REQUIRE(fixture.authority().validate_mutation(*grant.mutation_authority(), scope_name("facility.inventory")).code() ==
                ErrorCode::AuthorityRevoked);
    fixture.reopen();
  }
}

// ---------------------------------------------------------------------------
// Lifetime
// ---------------------------------------------------------------------------

CPE_TEST(contract_commands, a_closed_authority_reports_no_commit) {
  TestAuthority fixture;
  CPE_REQUIRE(fixture.authority().last_commit().has_value());
  fixture.authority().close();
  CPE_REQUIRE_THROWS_CODE((void)fixture.authority().last_commit(), ErrorCode::StoreNotFound);
  CPE_REQUIRE(!fixture.authority().initialized());
  CPE_REQUIRE_NO_THROW(fixture.authority().close());
}

CPE_TEST(contract_commands, a_moved_from_authority_is_closed_and_refuses_every_operation) {
  TestAuthority fixture;
  ControlPlaneEpochAuthority& source = fixture.authority();
  const std::string before = source.status().to_string();
  ControlPlaneEpochAuthority moved(std::move(source));
  CPE_REQUIRE_EQ(moved.status().to_string(), before);
  CPE_REQUIRE(source.closed());
  CPE_REQUIRE(!source.initialized());
  CPE_REQUIRE_THROWS_CODE((void)source.status(), ErrorCode::StoreNotFound);
  CPE_REQUIRE_THROWS_CODE((void)source.last_commit(), ErrorCode::StoreNotFound);
  CPE_REQUIRE_THROWS_CODE((void)source.accounting(), ErrorCode::StoreNotFound);
  CPE_REQUIRE_THROWS_CODE((void)source.current_epoch(), ErrorCode::StoreNotFound);
  CPE_REQUIRE_THROWS_CODE((void)source.history(HistoryQuery{}), ErrorCode::StoreNotFound);
  CPE_REQUIRE_THROWS_CODE((void)source.revocations(RevocationQuery{}), ErrorCode::StoreNotFound);
  CPE_REQUIRE_THROWS_CODE((void)source.controllers(ControllerQuery{}), ErrorCode::StoreNotFound);
  CPE_REQUIRE_THROWS_CODE((void)source.grants(GrantQuery{}), ErrorCode::StoreNotFound);
  CPE_REQUIRE_THROWS_CODE((void)source.controller_record(controller_id("authority-root")), ErrorCode::StoreNotFound);
  CPE_REQUIRE_THROWS_CODE((void)source.grant_record(GrantId::from_trusted(1)), ErrorCode::StoreNotFound);
  // Assigning over an open authority closes it and releases its writer lock.
  TestAuthority other("facility-beta");
  other.authority() = std::move(moved);
  CPE_REQUIRE_EQ(other.authority().status().domain().str(), std::string("facility-alpha"));
  CPE_REQUIRE_NO_THROW(other.reopen());
}

CPE_TEST(contract_commands, a_recovery_report_stays_readable_when_the_authority_is_closed) {
  TestAuthority fixture;
  fixture.reopen();
  const RecoveryReport& report = fixture.authority().recovery();
  const std::string before = report.to_string();
  fixture.authority().close();
  // Whatever the store released is used again.
  std::vector<std::unique_ptr<std::string>> reused;
  for (std::size_t size = 16; size <= 4096; size += 16) {
    for (int count = 0; count < 8; ++count) {
      reused.push_back(std::make_unique<std::string>(size, 'x'));
    }
  }
  CPE_REQUIRE_EQ(report.to_string(), before);
  CPE_REQUIRE_THROWS_CODE((void)fixture.authority().recovery(), ErrorCode::StoreNotFound);
}

CPE_TEST(contract_commands, closing_while_commands_run_loses_no_accepted_one) {
  TestAuthority fixture;
  constexpr std::size_t kWorkers = 4;
  std::vector<std::uint64_t> accepted(kWorkers, 0);
  std::vector<std::string> failures(kWorkers);
  std::atomic<std::uint64_t> total{0};
  std::vector<std::thread> workers;
  for (std::size_t index = 0; index < kWorkers; ++index) {
    workers.emplace_back([&, index] {
      try {
        while (true) {
          const auto outcome = fixture.authority().register_controller(registration("worker-" + std::to_string(index)));
          if (!outcome.has_value() || outcome.value().incarnation_number().value() != accepted[index] + 1) {
            failures[index] = "a registration was refused or skipped a number";
            return;
          }
          accepted[index] += 1;
          total.fetch_add(1);
        }
      } catch (const EpochError& error) {
        if (error.code() != ErrorCode::StoreNotFound) {
          failures[index] = error.what();
        }
      } catch (const std::exception& error) {
        failures[index] = error.what();
      }
    });
  }
  while (total.load() < 24) {
    std::this_thread::yield();
  }
  fixture.authority().close();
  for (std::thread& worker : workers) {
    worker.join();
  }
  fixture.reopen();
  for (std::size_t index = 0; index < kWorkers; ++index) {
    CPE_REQUIRE_EQ(failures[index], std::string());
    if (accepted[index] != 0) {
      const ControllerRecord record =
          fixture.authority().controller_record(controller_id("worker-" + std::to_string(index))).value();
      CPE_REQUIRE_EQ(record.incarnation_number().value(), accepted[index]);
    }
  }
}

CPE_TEST(contract_commands, a_snapshot_artifact_may_have_any_file_name) {
  TestAuthority fixture;
  const std::filesystem::path plain = fixture.file("copy.cpesnap");
  fixture.authority().write_snapshot_artifact(plain);
  // CJK, Cyrillic and Greek together: no single-byte code page holds all of them.
  const std::filesystem::path named =
      fixture.file("folder") / std::filesystem::path(std::u16string(u"\u5feb\u7167-\u0441\u043d\u0438\u043c\u043e\u043a-\u03b1.cpesnap"));
  std::filesystem::create_directory(fixture.file("folder"));
  CPE_REQUIRE_NO_THROW(fixture.authority().write_snapshot_artifact(named));
  CPE_REQUIRE_EQ(bytes_of(named), bytes_of(plain));
  CPE_REQUIRE_EQ(bytes_of(named), bytes_of(fixture.file(std::string(StoreLayout::snapshot_file))));
  std::size_t files = 0;
  for (const auto& entry : std::filesystem::directory_iterator(fixture.file("folder"))) {
    files += entry.is_regular_file() ? 1u : 0u;
  }
  CPE_REQUIRE_EQ(files, std::size_t{1});
}

CPE_TEST(contract_commands, a_snapshot_artifact_never_replaces_a_file_of_its_own_store) {
  TestAuthority fixture;
  (void)fixture.register_controller("worker");
  const std::string before = state_of(fixture);
  std::vector<ErrorCode> answers;
  for (const std::string_view name :
       {StoreLayout::floor_file, StoreLayout::previous_snapshot_file, StoreLayout::snapshot_file, StoreLayout::lock_file}) {
    try {
      fixture.authority().write_snapshot_artifact(fixture.store() / "." / std::string(name));
      answers.push_back(ErrorCode::Ok);
    } catch (const EpochError& error) {
      answers.push_back(error.code());
    }
  }
  CPE_REQUIRE_NO_THROW(fixture.reopen());
  CPE_REQUIRE(answers == std::vector<ErrorCode>(4, ErrorCode::PathInvalid));
  CPE_REQUIRE(state_of(fixture) == before);
}
