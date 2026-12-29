// Control Plane Epoch 1.0.0 - Summon Software Labs
// Suite: contract_image.
//
// The canonical image and its decoder. An image that contradicts itself is
// refused even when every digest and chain in it is correct, every state the
// authority can reach is read back byte for byte, and what an earlier version
// wrote stays readable.
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <limits>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "image.hpp"
#include "test_harness.hpp"
#include "test_support.hpp"

namespace {

using namespace cpe_test;
using namespace dccp::epoch;
using detail::AuthorityImage;
using detail::GrantState;

constexpr std::uint64_t kMaximum = std::numeric_limits<std::uint64_t>::max();

[[nodiscard]] Sha256Digest incarnation_of(const std::string& domain, const std::string& controller,
                                          std::uint64_t number) {
  return ControllerIncarnationId::derive(domain_id(domain), controller_id(controller),
                                         IncarnationNumber::from_trusted(number))
      .digest();
}

[[nodiscard]] detail::ProvenanceData provenance_at(std::uint64_t epoch, std::uint64_t sequence) {
  detail::ProvenanceData data;
  data.kind = ProvenanceSourceKind::Operator;
  data.source = "operator";
  data.recorded_epoch = epoch;
  data.recorded_sequence = sequence;
  data.record_digest = detail::compute_provenance_digest(data);
  return data;
}

[[nodiscard]] detail::ControllerData controller_at(const AuthorityImage& image, const std::string& name,
                                                   std::uint64_t number, std::uint64_t first_epoch,
                                                   std::uint64_t latest_epoch, std::uint64_t sequence) {
  detail::ControllerData data;
  data.controller = name;
  data.incarnation_number = number;
  data.incarnation_id = incarnation_of(image.domain, name, number);
  data.registration_count = number;
  data.first_registered_epoch = first_epoch;
  data.latest_registered_epoch = latest_epoch;
  for (std::uint64_t earlier = number - 1; earlier > 0 && data.superseded_incarnations.size() < 8; --earlier) {
    data.superseded_incarnations.push_back(incarnation_of(image.domain, name, earlier));
  }
  data.latest_registration_provenance = provenance_at(latest_epoch, sequence);
  return data;
}

[[nodiscard]] detail::GrantData grant_at(const AuthorityImage& image, std::uint64_t id, const std::string& controller,
                                         std::uint64_t number, std::uint64_t sequence, GrantState state) {
  detail::GrantData data;
  data.id = id;
  data.epoch = image.epoch;
  data.controller = controller;
  data.incarnation_number = number;
  data.incarnation_id = incarnation_of(image.domain, controller, number);
  data.scopes = {"facility.inventory"};
  data.sequence = sequence;
  data.state = state;
  data.provenance = provenance_at(image.epoch, sequence);
  return data;
}

[[nodiscard]] detail::RevocationData revocation_at(const AuthorityImage& image, std::uint64_t sequence,
                                                   const std::string& controller, std::uint64_t epoch,
                                                   std::uint64_t position) {
  detail::RevocationData data;
  data.sequence = sequence;
  data.controller = controller;
  data.epoch = epoch;
  data.issued_by = image.authority_root;
  data.issued_by_incarnation = incarnation_of(image.domain, image.authority_root, 1);
  data.issued_by_grant = 1;
  data.provenance = provenance_at(epoch, position);
  return data;
}

[[nodiscard]] detail::TransitionData transition_at(const AuthorityImage& image, std::uint64_t sequence,
                                                   std::uint64_t base_epoch, std::uint64_t new_epoch,
                                                   std::uint64_t position) {
  detail::TransitionData data;
  data.sequence = sequence;
  data.origin = base_epoch == 0;
  data.base_epoch = base_epoch;
  data.new_epoch = new_epoch;
  data.reason = data.origin ? EpochTransitionReason::Genesis : EpochTransitionReason::OperatorRequest;
  data.committed_by = image.authority_root;
  data.committed_by_incarnation = incarnation_of(image.domain, image.authority_root, 1);
  data.committed_by_grant = 1;
  data.controller_count = 1;
  data.provenance = provenance_at(new_epoch, position);
  return data;
}

[[nodiscard]] detail::IdempotencyData outcome_at(const std::string& controller, std::uint64_t sequence) {
  detail::IdempotencyData data;
  data.controller = controller;
  data.incarnation_id = digest_of("incarnation of " + controller);
  data.sequence = sequence;
  data.command_digest = digest_of("command " + std::to_string(sequence));
  data.result_blob.assign(5, std::byte{0x2A});
  return data;
}

/// Recomputes every record digest and both chains, so that nothing but the
/// contradiction itself can be what the decoder refuses. The digests of the
/// provenance entries are left as they are.
void seal(AuthorityImage& image) {
  for (detail::ControllerData& controller : image.controllers) {
    controller.record_digest = detail::compute_controller_digest(controller);
  }
  for (detail::GrantData& grant : image.grants) {
    grant.record_digest = detail::compute_grant_digest(grant);
  }
  Sha256Digest previous = image.revocation_anchor;
  for (detail::RevocationData& revocation : image.revocations) {
    revocation.previous_record_digest = previous;
    revocation.record_digest = detail::compute_revocation_digest(revocation);
    previous = revocation.record_digest;
  }
  previous = image.transition_anchor;
  for (detail::TransitionData& transition : image.transitions) {
    transition.previous_record_digest = previous;
    transition.record_digest = detail::compute_transition_digest(transition);
    previous = transition.record_digest;
  }
}

/// A domain in the middle of its life: a reinitialized instance that began at
/// epoch 3, a restarted worker, a revoked controller, and a grant in every state.
[[nodiscard]] AuthorityImage sample_image() {
  AuthorityImage image;
  image.domain = "facility-alpha";
  image.domain_instance = 2;
  image.epoch = 5;
  image.durable_generation = 40;
  image.authority_root = "authority-root";
  image.declared_scopes = default_scopes();

  image.controllers.push_back(controller_at(image, "authority-root", 1, 3, 3, 1));
  image.controllers.push_back(controller_at(image, "worker-a", 4, 3, 5, 14));
  image.controllers.back().revocation_through_incarnation = 2;
  image.controllers.push_back(controller_at(image, "worker-b", 1, 4, 4, 5));
  image.controllers.back().revocation_through_incarnation = 1;
  image.controllers.back().incarnation_state = IncarnationState::Revoked;

  image.grants.push_back(grant_at(image, 7, "authority-root", 1, 12, GrantState::Live));
  image.grants.back().scopes = {"authority.grant", "authority.revoke", "epoch.advance"};
  image.grants.push_back(grant_at(image, 8, "worker-a", 3, 13, GrantState::Superseded));
  image.grants.push_back(grant_at(image, 9, "worker-a", 4, 15, GrantState::Live));
  image.grants.push_back(grant_at(image, 10, "worker-b", 1, 16, GrantState::Revoked));
  image.grants.back().revoked_by_sequence = 2;
  image.grants.push_back(grant_at(image, 11, "worker-a", 4, 17, GrantState::Revoked));
  image.grants.back().authority_class = AuthorityClass::Observation;
  image.grants.back().revoked_by_sequence = 3;

  image.revocations.push_back(revocation_at(image, 1, "worker-a", 4, 9));
  image.revocations.back().through_incarnation = 2;
  image.revocations.push_back(revocation_at(image, 2, "worker-b", 5, 18));
  image.revocations.back().through_incarnation = 1;
  image.revocations.push_back(revocation_at(image, 3, "worker-a", 5, 19));
  image.revocations.back().target_kind = RevocationTargetKind::Grant;
  image.revocations.back().grant = 11;
  image.revocation_count = 3;

  image.transitions.push_back(transition_at(image, 1, 0, 3, 3));
  image.transitions.push_back(transition_at(image, 2, 3, 4, 8));
  image.transitions.push_back(transition_at(image, 3, 4, 5, 11));
  image.transition_count = 3;

  image.idempotency.push_back(outcome_at("worker-a", 1));
  image.idempotency.push_back(outcome_at("worker-a", 2));
  image.idempotency_count = 5;
  image.idempotency_evicted = 3;
  image.next_grant_id = 12;
  image.next_mutation_sequence = 30;
  seal(image);
  return image;
}

[[nodiscard]] std::vector<std::byte> encoded(const AuthorityImage& image) {
  return detail::encode_image(image, detail::default_image_limits());
}

[[nodiscard]] AuthorityImage decoded(const std::vector<std::byte>& payload) {
  return detail::decode_image(std::span<const std::byte>(payload), detail::default_image_limits());
}

struct Contradiction {
  std::string what;
  ErrorCode expected;
  std::function<void(AuthorityImage&)> apply;
};

/// Applies each contradiction to the sample alone and requires the exact
/// refusal. Every image that was let through is named in the failure.
void require_each_refused(const std::vector<Contradiction>& contradictions) {
  CPE_REQUIRE_NO_THROW(decoded(encoded(sample_image())));
  std::string wrong;
  for (const Contradiction& item : contradictions) {
    AuthorityImage image = sample_image();
    item.apply(image);
    seal(image);
    try {
      (void)decoded(encoded(image));
      wrong += "[accepted: " + item.what + "] ";
    } catch (const EpochError& error) {
      if (error.code() != item.expected) {
        wrong += "[" + item.what + ": " + error.explanation().to_string() + "] ";
      }
    }
  }
  CPE_REQUIRE_MSG(wrong.empty(), wrong);
}

void restamp(detail::ProvenanceData& provenance) {
  provenance.record_digest = detail::compute_provenance_digest(provenance);
}

[[nodiscard]] std::vector<std::byte> read_all(const std::filesystem::path& path) {
  std::ifstream stream(path, std::ios::binary);
  std::ostringstream content;
  content << stream.rdbuf();
  const std::string text = content.str();
  std::vector<std::byte> bytes;
  bytes.reserve(text.size());
  for (const char character : text) {
    bytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
  }
  return bytes;
}

void write_all(const std::filesystem::path& path, const std::vector<std::byte>& bytes) {
  std::ofstream stream(path, std::ios::binary | std::ios::trunc);
  stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

}  // namespace

// ---------------------------------------------------------------------------
// Contradictions inside an image whose digests and chains are all correct
// ---------------------------------------------------------------------------

CPE_TEST(contract_image, the_digest_of_every_provenance_entry_is_verified) {
  require_each_refused({
      {"controller", ErrorCode::DigestMismatch,
       [](AuthorityImage& image) {
         image.controllers[1].latest_registration_provenance.record_digest = digest_of("other");
       }},
      {"grant", ErrorCode::DigestMismatch,
       [](AuthorityImage& image) { image.grants[2].provenance.record_digest = digest_of("other"); }},
      {"revocation", ErrorCode::DigestMismatch,
       [](AuthorityImage& image) { image.revocations[1].provenance.record_digest = digest_of("other"); }},
      {"transition", ErrorCode::DigestMismatch,
       [](AuthorityImage& image) { image.transitions[1].provenance.record_digest = digest_of("other"); }},
  });
}

CPE_TEST(contract_image, no_record_lies_beyond_the_current_epoch) {
  require_each_refused({
      {"registration", ErrorCode::OrderingViolation,
       [](AuthorityImage& image) { image.controllers[1].latest_registered_epoch = 6; }},
      {"registration provenance", ErrorCode::OrderingViolation,
       [](AuthorityImage& image) { image.controllers[1].latest_registration_provenance = provenance_at(6, 14); }},
      {"grant provenance", ErrorCode::OrderingViolation,
       [](AuthorityImage& image) { image.grants[2].provenance = provenance_at(6, 15); }},
      {"revocation provenance", ErrorCode::OrderingViolation,
       [](AuthorityImage& image) { image.revocations[1].provenance = provenance_at(6, 18); }},
      {"transition provenance", ErrorCode::OrderingViolation,
       [](AuthorityImage& image) { image.transitions[1].provenance = provenance_at(6, 8); }},
  });
}

CPE_TEST(contract_image, no_record_lies_at_a_position_that_is_still_to_be_given_out) {
  require_each_refused({
      {"registration", ErrorCode::OrderingViolation,
       [](AuthorityImage& image) { image.controllers[1].latest_registration_provenance = provenance_at(5, 30); }},
      {"grant", ErrorCode::OrderingViolation, [](AuthorityImage& image) { image.grants[2].sequence = 30; }},
      {"grant provenance", ErrorCode::OrderingViolation,
       [](AuthorityImage& image) { image.grants[2].provenance = provenance_at(5, 30); }},
      {"revocation", ErrorCode::OrderingViolation,
       [](AuthorityImage& image) { image.revocations[1].provenance = provenance_at(5, 30); }},
      {"transition", ErrorCode::OrderingViolation,
       [](AuthorityImage& image) { image.transitions[1].provenance = provenance_at(4, 30); }},
  });
}

CPE_TEST(contract_image, a_grant_identifier_named_by_a_ledger_can_never_be_issued_again) {
  require_each_refused({
      {"grant that committed a transition", ErrorCode::OrderingViolation,
       [](AuthorityImage& image) { image.transitions[1].committed_by_grant = 12; }},
      {"grant that issued a revocation", ErrorCode::OrderingViolation,
       [](AuthorityImage& image) { image.revocations[0].issued_by_grant = 12; }},
      {"revoked grant", ErrorCode::OrderingViolation,
       [](AuthorityImage& image) {
         image.revocations.push_back(revocation_at(image, 4, "worker-a", 5, 20));
         image.revocations.back().target_kind = RevocationTargetKind::Grant;
         image.revocations.back().grant = 12;
         image.revocation_count = 4;
       }},
  });
}

CPE_TEST(contract_image, the_ledgers_name_only_registered_controllers) {
  require_each_refused({
      {"transition", ErrorCode::CountMismatch,
       [](AuthorityImage& image) { image.transitions[1].committed_by = "nobody"; }},
      {"revocation target", ErrorCode::CountMismatch,
       [](AuthorityImage& image) { image.revocations[0].controller = "nobody"; }},
      {"revocation issuer", ErrorCode::CountMismatch,
       [](AuthorityImage& image) { image.revocations[0].issued_by = "nobody"; }},
  });
}

CPE_TEST(contract_image, the_transition_ledger_starts_at_its_origin_and_skips_no_epoch) {
  require_each_refused({
      {"skipped epoch", ErrorCode::OrderingViolation,
       [](AuthorityImage& image) {
         image.transitions[0].new_epoch = 1;
         image.transitions[0].provenance = provenance_at(1, 3);
         image.controllers[0].first_registered_epoch = 1;
       }},
      {"repeated epoch", ErrorCode::OrderingViolation,
       [](AuthorityImage& image) {
         image.transitions[1].base_epoch = 4;
         image.transitions[1].new_epoch = 5;
       }},
      {"missing origin", ErrorCode::OrderingViolation,
       [](AuthorityImage& image) {
         image.transitions[0].origin = false;
         image.transitions[0].base_epoch = 2;
       }},
  });
}

CPE_TEST(contract_image, a_controller_record_does_not_contradict_its_incarnations) {
  require_each_refused({
      {"newest incarnation superseded", ErrorCode::CountMismatch,
       [](AuthorityImage& image) { image.controllers[1].incarnation_state = IncarnationState::Superseded; }},
      {"revoked above its fence", ErrorCode::CountMismatch,
       [](AuthorityImage& image) { image.controllers[1].incarnation_state = IncarnationState::Revoked; }},
      {"revoked without a fence", ErrorCode::CountMismatch,
       [](AuthorityImage& image) { image.controllers[2].revocation_through_incarnation.reset(); }},
      {"foreign superseded identity", ErrorCode::DigestMismatch,
       [](AuthorityImage& image) {
         image.controllers[1].superseded_incarnations[1] = incarnation_of(image.domain, "worker-b", 1);
       }},
      {"repeated superseded identity", ErrorCode::DigestMismatch,
       [](AuthorityImage& image) {
         image.controllers[1].superseded_incarnations[1] = image.controllers[1].superseded_incarnations[0];
       }},
      {"more superseded incarnations than registrations", ErrorCode::CountMismatch,
       [](AuthorityImage& image) {
         image.controllers[0].superseded_incarnations.push_back(incarnation_of(image.domain, "worker-b", 1));
       }},
  });
}

CPE_TEST(contract_image, no_grant_is_live_against_the_record_of_its_controller) {
  require_each_refused({
      {"live under a revoked controller", ErrorCode::CountMismatch,
       [](AuthorityImage& image) {
         image.grants[3].state = GrantState::Live;
         image.grants[3].revoked_by_sequence.reset();
       }},
      {"identity of another controller", ErrorCode::DigestMismatch,
       [](AuthorityImage& image) { image.grants[2].incarnation_id = incarnation_of(image.domain, "worker-b", 1); }},
      {"identity of another incarnation", ErrorCode::DigestMismatch,
       [](AuthorityImage& image) { image.grants[1].incarnation_id = incarnation_of(image.domain, "worker-a", 2); }},
      {"no scope", ErrorCode::CountMismatch, [](AuthorityImage& image) { image.grants[2].scopes.clear(); }},
  });
}

CPE_TEST(contract_image, retained_and_evicted_outcomes_add_up_to_the_recorded_total) {
  require_each_refused({
      {"one evicted outcome too few", ErrorCode::CountMismatch,
       [](AuthorityImage& image) { image.idempotency_evicted = 2; }},
      {"one evicted outcome too many", ErrorCode::CountMismatch,
       [](AuthorityImage& image) { image.idempotency_evicted = 4; }},
      {"a sum that wraps", ErrorCode::CountMismatch,
       [](AuthorityImage& image) {
         image.idempotency_count = 2;
         image.idempotency_evicted = kMaximum;
       }},
  });
}

CPE_TEST(contract_image, a_controller_revocation_states_how_far_it_reaches) {
  require_each_refused({
      {"no incarnation", ErrorCode::CountMismatch,
       [](AuthorityImage& image) { image.revocations[0].through_incarnation.reset(); }},
  });
}

CPE_TEST(contract_image, stored_text_is_held_to_its_own_bound_and_grammar) {
  require_each_refused({
      {"note above its bound", ErrorCode::TextTooLong,
       [](AuthorityImage& image) {
         image.grants[2].provenance.note = std::string(max_note_length + 1, 'n');
         restamp(image.grants[2].provenance);
       }},
      {"note of two lines", ErrorCode::TextControlCharacter,
       [](AuthorityImage& image) {
         image.transitions[1].provenance.note = "first\nsecond";
         restamp(image.transitions[1].provenance);
       }},
  });
}

CPE_TEST(contract_image, verifying_an_image_covers_its_order_and_every_bound) {
  struct Case {
    std::string what;
    ErrorCode expected;
    std::function<void(AuthorityImage&, detail::ImageLimits&)> apply;
  };
  const std::vector<Case> cases{
      {"scopes", ErrorCode::OrderingViolation,
       [](AuthorityImage& image, detail::ImageLimits&) {
         std::swap(image.declared_scopes[0], image.declared_scopes[1]);
       }},
      {"controllers", ErrorCode::OrderingViolation,
       [](AuthorityImage& image, detail::ImageLimits&) { std::swap(image.controllers[1], image.controllers[2]); }},
      {"grants", ErrorCode::OrderingViolation,
       [](AuthorityImage& image, detail::ImageLimits&) { image.grants.push_back(image.grants[2]); }},
      {"outcomes", ErrorCode::OrderingViolation,
       [](AuthorityImage& image, detail::ImageLimits&) { std::swap(image.idempotency[0], image.idempotency[1]); }},
      {"revocation bound", ErrorCode::IntegrityLimitExceeded,
       [](AuthorityImage&, detail::ImageLimits& limits) { limits.max_revocations = 2; }},
      {"transition bound", ErrorCode::IntegrityLimitExceeded,
       [](AuthorityImage&, detail::ImageLimits& limits) { limits.max_transitions = 2; }},
      {"outcome bound", ErrorCode::IntegrityLimitExceeded,
       [](AuthorityImage&, detail::ImageLimits& limits) { limits.max_idempotency = 1; }},
  };
  CPE_REQUIRE_NO_THROW((detail::verify_image(sample_image(), detail::default_image_limits()), 0));
  std::string wrong;
  for (const Case& item : cases) {
    AuthorityImage image = sample_image();
    detail::ImageLimits limits = detail::default_image_limits();
    item.apply(image, limits);
    try {
      detail::verify_image(image, limits);
      wrong += "[accepted: " + item.what + "] ";
    } catch (const EpochError& error) {
      if (error.code() != item.expected) {
        wrong += "[" + item.what + ": " + error.explanation().to_string() + "] ";
      }
    }
  }
  CPE_REQUIRE_MSG(wrong.empty(), wrong);
}

// ---------------------------------------------------------------------------
// The floor of a reinitialized store
// ---------------------------------------------------------------------------

CPE_TEST(contract_image, a_store_reinitialized_from_an_assertion_opens_again_later) {
  TestAuthority fixture;
  (void)fixture.register_controller("ctrl-a");
  fixture.close();
  std::error_code ignored;
  std::filesystem::remove(fixture.file(std::string(StoreLayout::floor_file)), ignored);
  std::filesystem::remove(fixture.file(std::string(StoreLayout::previous_snapshot_file)), ignored);
  const std::filesystem::path live = fixture.file(std::string(StoreLayout::snapshot_file));
  std::vector<std::byte> bytes = read_all(live);
  bytes[0] = std::byte{'X'};
  write_all(live, bytes);

  // Nothing is readable any more: the operator asserts epoch 7, and the
  // repairing process ends before it initializes the domain.
  fixture.reopen(StoreOpenMode::ReadWrite, RecoveryPolicy::ReinitializeDomain, 7);
  CPE_REQUIRE(fixture.authority().recovery().outcome() == RecoveryOutcome::ReinitializedDamagedStore);
  fixture.close();

  fixture.reopen();
  CPE_REQUIRE(!fixture.authority().initialized());
  InitializeDomainRequest request;
  request.domain = domain_id();
  request.authority_root = controller_id("authority-root");
  request.provenance = provenance_input("operator", ProvenanceSourceKind::Initialization);
  request.scopes = scope_list(default_scopes());
  CPE_REQUIRE(fixture.authority().initialize(std::move(request)).has_value());
  CPE_REQUIRE_EQ(fixture.authority().status().epoch().value(), 8u);
  CPE_REQUIRE_EQ(fixture.authority().status().domain_instance().value(), 1u);
}

// ---------------------------------------------------------------------------
// What must stay readable
// ---------------------------------------------------------------------------

CPE_TEST(contract_image, text_with_a_c1_control_written_by_an_earlier_version_is_still_read) {
  AuthorityImage image = sample_image();
  image.grants[2].provenance.note = "line\xC2\x85next";
  image.grants[2].provenance.external = ExternalRef::from_trusted("asi", "device\xC2\x9B" "7");
  restamp(image.grants[2].provenance);
  seal(image);
  const std::vector<std::byte> payload = encoded(image);
  const AuthorityImage read = decoded(payload);
  CPE_REQUIRE(encoded(read) == payload);
  CPE_REQUIRE_EQ(read.grants[2].provenance.note, image.grants[2].provenance.note);
}

CPE_TEST(contract_image, the_longest_texts_and_the_highest_counters_are_read_back) {
  AuthorityImage image;
  image.domain = std::string(max_identifier_length, 'd');
  image.domain_instance = kMaximum;
  image.epoch = kMaximum;
  image.durable_generation = kMaximum;
  image.authority_root = std::string(max_identifier_length, 'r');
  image.declared_scopes = {"authority.grant", "authority.revoke", "epoch.advance"};
  for (std::size_t index = 0; index + 3 < max_scopes_per_authority; ++index) {
    image.declared_scopes.push_back("s" + std::to_string(100 + index) + std::string(max_identifier_length - 4, 'x'));
  }
  image.controllers.push_back(controller_at(image, image.authority_root, kMaximum, 1, kMaximum, kMaximum - 1));
  CPE_REQUIRE_EQ(image.controllers.back().superseded_incarnations.size(), std::size_t{8});
  detail::ProvenanceData& provenance = image.controllers.back().latest_registration_provenance;
  provenance.source = std::string(max_identifier_length, 'p');
  provenance.external = ExternalRef::from_trusted(std::string(max_external_reference_kind_length, 'k'),
                                                  std::string(max_external_reference_length, ':'));
  provenance.note = std::string(max_note_length, '~');
  restamp(provenance);

  image.grants.push_back(
      grant_at(image, kMaximum - 1, image.authority_root, kMaximum, kMaximum - 1, GrantState::Live));
  image.grants.back().scopes = image.declared_scopes;

  image.transition_anchor = digest_of("trimmed transition");
  image.transition_trimmed = kMaximum - 4;
  image.transition_count = kMaximum - 1;
  for (std::uint64_t back = 3; back > 0; --back) {
    image.transitions.push_back(
        transition_at(image, kMaximum - back, kMaximum - back, kMaximum - back + 1, kMaximum - 1));
    image.transitions.back().fenced_grant_count = kMaximum;
    image.transitions.back().controller_count = kMaximum;
  }
  image.revocation_anchor = digest_of("trimmed revocation");
  image.revocation_trimmed = kMaximum - 1;
  image.revocation_count = kMaximum;
  image.revocations.push_back(revocation_at(image, kMaximum, image.authority_root, kMaximum, kMaximum - 1));
  image.revocations.back().through_incarnation = kMaximum - 1;
  image.idempotency.push_back(outcome_at(std::string(max_identifier_length, 'i'), kMaximum));
  image.idempotency.back().result_blob.assign(max_idempotency_blob_bytes, std::byte{0xFF});
  image.idempotency_count = kMaximum;
  image.idempotency_evicted = kMaximum - 1;
  image.next_grant_id = kMaximum;
  image.next_mutation_sequence = kMaximum;
  seal(image);

  const std::vector<std::byte> payload = encoded(image);
  const AuthorityImage read = decoded(payload);
  CPE_REQUIRE(encoded(read) == payload);
  CPE_REQUIRE_EQ(read.epoch, kMaximum);
  CPE_REQUIRE_EQ(read.grants[0].scopes.size(), max_scopes_per_authority);
  CPE_REQUIRE_EQ(read.controllers[0].latest_registration_provenance.note.size(), max_note_length);
}

CPE_TEST(contract_image, bytes_are_either_refused_or_the_canonical_form_of_what_was_read) {
  const std::vector<std::byte> payload = encoded(sample_image());
  for (std::size_t length = 0; length < payload.size(); ++length) {
    const std::vector<std::byte> cut(payload.begin(), payload.begin() + static_cast<std::ptrdiff_t>(length));
    bool refused = false;
    try {
      (void)decoded(cut);
    } catch (const EpochError&) {
      refused = true;
    }
    CPE_REQUIRE_MSG(refused, "accepted after " + std::to_string(length) + " bytes");
  }
  std::vector<std::byte> longer = payload;
  longer.push_back(std::byte{0});
  CPE_REQUIRE_THROWS_CODE(decoded(longer), ErrorCode::TrailingBytes);

  for (std::size_t offset = 0; offset < payload.size(); ++offset) {
    for (const unsigned int flip : {0x01u, 0x80u, 0xFFu}) {
      std::vector<std::byte> changed = payload;
      changed[offset] ^= static_cast<std::byte>(flip);
      try {
        const AuthorityImage read = decoded(changed);
        CPE_REQUIRE_MSG(encoded(read) == changed, "two encodings of one image at offset " + std::to_string(offset));
      } catch (const EpochError& error) {
        const ErrorCategory category = error.explanation().category();
        CPE_REQUIRE_MSG(category == ErrorCategory::Integrity || category == ErrorCategory::Identity,
                        "offset " + std::to_string(offset) + ": " + error.explanation().to_string());
      }
    }
  }
}

CPE_TEST(contract_image, every_state_the_commands_can_reach_is_read_back_unchanged) {
#if defined(NDEBUG) && !defined(__SANITIZE_ADDRESS__)
  constexpr int rounds = 260;
#else
  constexpr int rounds = 90;
#endif
  DeterministicRandom random(0x222B0001ull);
  TestAuthority fixture;
  const std::vector<std::string> names{"authority-root", "worker-a", "worker-b", "worker-c"};
  MutationAuthority root = fixture.root_authority();
  std::uint64_t operation = 0;
  std::uint64_t accepted = 0;

  const auto provenance = [&random]() {
    std::optional<ExternalRef> external;
    if (random.next_below(3) == 0) {
      external = ExternalRef::parse("asi", std::string(1 + random.next_below(max_external_reference_length), 'v'))
                     .value();
    }
    return ProvenanceInput::create(static_cast<ProvenanceSourceKind>(1 + random.next_below(5)),
                                   ProvenanceSourceId::parse("operator", "source").value(), std::move(external),
                                   std::string(random.next_below(max_note_length + 1), 'n'))
        .value();
  };
  const auto current = [&fixture](const std::string& name) {
    return fixture.authority().controller_record(controller_id(name));
  };
  const auto key_of = [&](const MutationAuthority& authority) {
    return IdempotencyKey::create(authority.controller(), authority.incarnation(),
                                  OperationSequence::from_value(++operation, "operation").value())
        .value();
  };

  for (int round = 0; round < rounds; ++round) {
    const std::string name = names[random.next_below(names.size())];
    const bool keyed = random.next_below(2) == 0;
    bool committed = false;
    switch (random.next_below(8)) {
      case 0:
      case 1: {
        RegisterControllerRequest request;
        request.controller = controller_id(name);
        request.provenance = provenance();
        if (keyed) {
          request.idempotency = key_of(root);
        }
        committed = fixture.authority().register_controller(std::move(request)).has_value();
        break;
      }
      case 2:
      case 3:
      case 4: {
        const Result<ControllerRecord> record = current(name);
        if (!record.has_value()) {
          break;
        }
        AcquireAuthorityRequest request;
        request.authority_class =
            random.next_below(2) == 0 ? AuthorityClass::Mutation : AuthorityClass::Observation;
        request.controller = controller_id(name);
        request.incarnation = record.value().incarnation_id();
        request.scopes = scope_set({"facility.inventory", "facility.topology"});
        request.sponsor = root;
        request.provenance = provenance();
        if (keyed) {
          request.idempotency = key_of(root);
        }
        committed = fixture.authority().acquire_authority(std::move(request)).has_value();
        break;
      }
      case 5: {
        AdvanceEpochRequest request;
        request.expected_current = fixture.authority().current_epoch();
        request.authority = root;
        request.reason = static_cast<EpochTransitionReason>(1 + random.next_below(5));
        request.provenance = provenance();
        if (keyed) {
          request.idempotency = key_of(root);
        }
        committed = fixture.authority().advance_epoch(std::move(request)).has_value();
        break;
      }
      default: {
        RevokeAuthorityRequest request;
        const Result<ControllerRecord> record = current(name);
        if (!record.has_value()) {
          break;
        }
        const Result<GrantPage> page = fixture.authority().grants(GrantQuery{});
        const std::vector<AuthorityGrantRecord>& grants = page.value().records();
        if (random.next_below(2) == 0 && !grants.empty()) {
          const AuthorityGrantRecord& chosen = grants[random.next_below(grants.size())];
          request.target = RevocationTarget::grant(chosen.id(), chosen.controller());
        } else {
          const std::uint64_t through = 1 + random.next_below(record.value().incarnation_number().value() + 2);
          request.target =
              RevocationTarget::controller_through(controller_id(name), IncarnationNumber::from_trusted(through));
        }
        request.reason = static_cast<RevocationReason>(1 + random.next_below(6));
        request.authority = root;
        request.provenance = provenance();
        if (keyed) {
          request.idempotency = key_of(root);
        }
        committed = fixture.authority().revoke_authority(std::move(request)).has_value();
        break;
      }
    }
    accepted += committed ? 1u : 0u;

    const detail::FileEnvelope envelope =
        detail::decode_envelope(read_all(fixture.file(std::string(StoreLayout::snapshot_file))),
                                max_snapshot_bytes + detail::envelope_header_bytes);
    try {
      const AuthorityImage read = decoded(envelope.payload);
      CPE_REQUIRE_MSG(encoded(read) == envelope.payload, "round " + std::to_string(round));
    } catch (const EpochError& error) {
      CPE_REQUIRE_MSG(false, "round " + std::to_string(round) + ": " + error.explanation().to_string());
    }

    // The root keeps an authority that covers the administrative scopes: it
    // registers again above its own fence whenever it was revoked.
    while (!fixture.authority().validate_mutation(root, authority_grant_scope()).accepted()) {
      const ControllerRecord record = current("authority-root").value();
      if (record.revocation_through_incarnation().has_value() &&
          *record.revocation_through_incarnation() >= record.incarnation_number()) {
        (void)fixture.register_controller("authority-root");
        continue;
      }
      root = fixture.root_authority();
    }
  }
  CPE_REQUIRE(accepted > static_cast<std::uint64_t>(rounds) / 2);
  const StoreInspection inspection = inspect_store(fixture.store());
  CPE_REQUIRE_MSG(inspection.verified() && inspection.problems().empty(), inspection.to_string());
}
