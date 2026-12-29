// Control Plane Epoch 1.0.0 - Summon Software Labs
// Scope sets, claims, token texts, fencing tokens, and idempotency keys.
#include <algorithm>
#include <cstdint>
#include <limits>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "control_plane_epoch/control_plane_epoch.hpp"

#include "test_harness.hpp"
#include "test_support.hpp"

using namespace dccp::epoch;

namespace {

constexpr std::uint64_t kLargest = std::numeric_limits<std::uint64_t>::max();

struct Parts {
  std::string domain = "facility-alpha";
  std::uint64_t epoch = 1;
  std::string controller = "worker-a";
  std::string boot = "boot 1";
  std::uint64_t grant = 1;
  std::vector<std::string> scopes = {"facility.a", "facility.b"};
};

AuthorityClaims claims_of(const Parts& parts) {
  auto claims = AuthorityClaims::create(cpe_test::domain_id(parts.domain), Epoch::from_trusted(parts.epoch),
                                        cpe_test::controller_id(parts.controller),
                                        ControllerIncarnationId::from_digest(cpe_test::digest_of(parts.boot)),
                                        GrantId::from_trusted(parts.grant), cpe_test::scope_set(parts.scopes));
  CPE_REQUIRE_MSG(claims.has_value(), claims.rejection().to_string());
  return claims.move_value();
}

std::string longest_name(const std::string& start) {
  return start + std::string(max_identifier_length - start.size(), 'z');
}

std::vector<std::string> most_scopes() {
  std::vector<std::string> names;
  for (std::size_t index = 0; index < max_scopes_per_authority; ++index) {
    names.push_back(longest_name("scope" + std::to_string(100 + index)));
  }
  return names;
}

template <class Token>
void require_text_round_trip(const Parts& parts) {
  const Token token = Token::from_claims(claims_of(parts));
  const std::string text = token.to_string();
  const Result<Token> back = Token::parse(text);
  CPE_REQUIRE_MSG(back.has_value(), text + ": " + back.rejection().to_string());
  CPE_REQUIRE(back.value() == token);
  CPE_REQUIRE_EQ(back.value().to_string(), text);
  CPE_REQUIRE(back.value().digest() == token.digest());
  CPE_REQUIRE(back.value().verify_integrity().accepted());
  CPE_REQUIRE_EQ(back.value().domain().str(), parts.domain);
  CPE_REQUIRE_EQ(back.value().epoch().value(), parts.epoch);
  CPE_REQUIRE_EQ(back.value().controller().str(), parts.controller);
  CPE_REQUIRE_EQ(back.value().grant().value(), parts.grant);
  CPE_REQUIRE_EQ(back.value().scopes().size(), parts.scopes.size());
  for (const std::string& scope : parts.scopes) {
    CPE_REQUIRE(back.value().covers(cpe_test::scope_name(scope)));
  }
  CPE_REQUIRE(!back.value().covers(cpe_test::scope_name("facility.never")));
  CPE_REQUIRE(!back.value().covers(ScopeName{}));
}

bool is_lower_hex_letter(char character) { return character >= 'a' && character <= 'f'; }

/// Reads the names of an enumeration back for every value it has, and refuses
/// every other number and every other spelling.
template <class Enumeration, class Name, class Parse>
void require_names_read_back(std::uint32_t maximum, Name name, Parse parse) {
  std::set<std::string> names;
  for (std::uint32_t number = 1; number <= maximum; ++number) {
    const std::string text(name(static_cast<Enumeration>(number)));
    CPE_REQUIRE_MSG(text != "unknown", "value " + std::to_string(number) + " has no name");
    CPE_REQUIRE_MSG(names.insert(text).second, text + " names two values");
    const Result<Enumeration> back = parse(text);
    CPE_REQUIRE_MSG(back.has_value(), text + " does not read back");
    CPE_REQUIRE(back.value() == static_cast<Enumeration>(number));
    for (const std::string& other : {text + " ", " " + text, text.substr(1), text + std::string(1, '\0')}) {
      CPE_REQUIRE_MSG(!parse(other).has_value(), "'" + other + "' was accepted");
    }
  }
  CPE_REQUIRE(name(static_cast<Enumeration>(0)) == "unknown");
  CPE_REQUIRE(name(static_cast<Enumeration>(maximum + 1)) == "unknown");
  CPE_REQUIRE(!parse("unknown").has_value());
  CPE_REQUIRE(!parse("").has_value());
}

}  // namespace

// ---------------------------------------------------------------------------
// Scope sets
// ---------------------------------------------------------------------------

CPE_TEST(contract_token, a_scope_set_is_ordered_whatever_the_order_it_came_in) {
  std::vector<std::string> names = {"b", "a.b", "a", "Z", "a-b", "a_b", "0", "ab"};
  std::sort(names.begin(), names.end());
  const AuthorityScopeSet expected = cpe_test::scope_set(names);
  for (std::size_t round = 0; round < 200; ++round) {
    std::next_permutation(names.begin(), names.end());
    const AuthorityScopeSet set = cpe_test::scope_set(names);
    CPE_REQUIRE(set == expected);
    CPE_REQUIRE_EQ(set.to_string(), expected.to_string());
    CPE_REQUIRE(std::is_sorted(set.scopes().begin(), set.scopes().end()));
    for (const std::string& name : names) {
      CPE_REQUIRE(set.contains(cpe_test::scope_name(name)));
    }
    CPE_REQUIRE(!set.contains(cpe_test::scope_name("abc")));
    CPE_REQUIRE(!set.contains(cpe_test::scope_name("z")));
  }
}

CPE_TEST(contract_token, a_scope_set_holds_its_bound_and_not_one_more) {
  std::vector<std::string> names = most_scopes();
  CPE_REQUIRE_EQ(cpe_test::scope_set(names).size(), max_scopes_per_authority);
  names.push_back("facility.extra");
  CPE_REQUIRE(AuthorityScopeSet::create(cpe_test::scope_list(names)).code() == ErrorCode::SizeLimitExceeded);

  CPE_REQUIRE(AuthorityScopeSet::create({}).value().empty());
  CPE_REQUIRE(AuthorityScopeSet::create({ScopeName{}}).code() == ErrorCode::ScopeUnknown);
  CPE_REQUIRE(AuthorityScopeSet::create(cpe_test::scope_list({"b", "a", "b"})).code() == ErrorCode::ScopeDuplicate);
}

CPE_TEST(contract_token, the_text_of_a_scope_set_reads_back_and_no_other_text_does) {
  for (const std::vector<std::string>& names :
       {std::vector<std::string>{}, std::vector<std::string>{"a"}, std::vector<std::string>{"a", "b", "c.d"},
        most_scopes()}) {
    const AuthorityScopeSet set = cpe_test::scope_set(names);
    const Result<AuthorityScopeSet> back = AuthorityScopeSet::parse(set.to_string());
    CPE_REQUIRE(back.has_value());
    CPE_REQUIRE(back.value() == set);
  }
  for (const char* text : {"", "+", "a+", "+a", "a++b", "b+a", "a+a", "-+a", "a+-", "--", " a", "a ", "a b", "a,b", "a:b"}) {
    CPE_REQUIRE_MSG(!AuthorityScopeSet::parse(text).has_value(), "'" + std::string(text) + "' was accepted");
  }
}

// ---------------------------------------------------------------------------
// Token texts
// ---------------------------------------------------------------------------

CPE_TEST(contract_token, every_token_reads_its_own_text_back) {
  for (const std::uint64_t number : {std::uint64_t{1}, std::uint64_t{10}, kLargest - 1, kLargest}) {
    for (const bool longest : {false, true}) {
      for (const std::size_t scopes : {std::size_t{0}, std::size_t{1}, max_scopes_per_authority}) {
        Parts parts;
        parts.domain = longest ? longest_name("d") : "d";
        parts.controller = longest ? longest_name("c") : "0";
        parts.epoch = number;
        parts.grant = number == kLargest ? kLargest : number + 1;
        parts.scopes = most_scopes();
        parts.scopes.resize(scopes);
        require_text_round_trip<MutationAuthority>(parts);
        require_text_round_trip<ObservationAuthority>(parts);
      }
    }
  }
}

CPE_TEST(contract_token, a_token_with_any_one_character_changed_added_or_missing_is_refused) {
  const std::string text = MutationAuthority::from_claims(claims_of(Parts{})).to_string();
  const std::string others = std::string("0123456789abcdefgzAFZ.:+-_ \t\n/") + std::string(1, '\0') + "\xC3";
  const std::size_t boot = text.find(":worker-a:") + 10;
  const std::size_t fence = text.size() - 64;
  for (std::size_t position = 0; position <= text.size(); ++position) {
    for (const char other : others) {
      const std::string added = text.substr(0, position) + other + text.substr(position);
      CPE_REQUIRE_MSG(!MutationAuthority::parse(added).has_value(), "accepted: " + added);
      if (position == text.size() || text[position] == other) {
        continue;
      }
      // The two spellings of a hexadecimal digit are one value.
      if (is_lower_hex_letter(text[position]) && other == static_cast<char>(text[position] - 'a' + 'A') &&
          ((position >= boot && position < boot + 64) || position >= fence)) {
        continue;
      }
      std::string changed = text;
      changed[position] = other;
      CPE_REQUIRE_MSG(!MutationAuthority::parse(changed).has_value(), "accepted: " + changed);
    }
    if (position < text.size()) {
      const std::string missing = text.substr(0, position) + text.substr(position + 1);
      CPE_REQUIRE_MSG(!MutationAuthority::parse(missing).has_value(), "accepted: " + missing);
      CPE_REQUIRE(!MutationAuthority::parse(text.substr(0, position)).has_value());
    }
  }
}

CPE_TEST(contract_token, a_token_of_one_class_never_reads_as_the_other) {
  const AuthorityClaims claims = claims_of(Parts{});
  const std::string mutation = MutationAuthority::from_claims(claims).to_string();
  const std::string observation = ObservationAuthority::from_claims(claims).to_string();
  CPE_REQUIRE(ObservationAuthority::parse(mutation).code() == ErrorCode::AuthorityClassMismatch);
  CPE_REQUIRE(MutationAuthority::parse(observation).code() == ErrorCode::AuthorityClassMismatch);

  const std::string relabelled = "cpe1:observation" + mutation.substr(std::string("cpe1:mutation").size());
  CPE_REQUIRE(ObservationAuthority::parse(relabelled).code() == ErrorCode::TokenTampered);
  CPE_REQUIRE(MutationAuthority::from_claims(claims).fencing_token() !=
              ObservationAuthority::from_claims(claims).fencing_token());
}

CPE_TEST(contract_token, a_text_longer_than_any_token_is_refused_in_a_short_answer) {
  Parts longest;
  longest.domain = longest_name("d");
  longest.controller = longest_name("c");
  longest.epoch = kLargest;
  longest.grant = kLargest;
  longest.scopes = most_scopes();
  const std::string text = ObservationAuthority::from_claims(claims_of(longest)).to_string();
  CPE_REQUIRE_EQ(text.size(), std::size_t{6590});
  CPE_REQUIRE(ObservationAuthority::parse(text).has_value());
  CPE_REQUIRE(ObservationAuthority::parse(text + "0").code() == ErrorCode::TokenMalformed);

  const std::string flood = "cpe1:" + std::string(max_frame_payload_bytes, 'x') + ":a:1:b:c:1:-:d";
  const Result<MutationAuthority> refused = MutationAuthority::parse(flood);
  CPE_REQUIRE(refused.code() == ErrorCode::TokenMalformed);
  CPE_REQUIRE_MSG(refused.rejection().detail().size() < 200,
                  "the refusal is " + std::to_string(refused.rejection().detail().size()) + " bytes long");
}

CPE_TEST(contract_token, default_constructed_tokens_and_claims_are_nothing) {
  const MutationAuthority nothing;
  CPE_REQUIRE(nothing.is_zero());
  CPE_REQUIRE(nothing.verify_integrity().code() == ErrorCode::TokenTampered);
  CPE_REQUIRE(!nothing.covers(ScopeName{}));
  CPE_REQUIRE(!nothing.covers(authority_grant_scope()));
  CPE_REQUIRE(!MutationAuthority::parse(nothing.to_string()).has_value());
  CPE_REQUIRE(!ObservationAuthority::parse(ObservationAuthority{}.to_string()).has_value());
  CPE_REQUIRE(!MutationAuthority::parse("").has_value());

  const Parts parts;
  const FacilityAuthorityDomainId domain = cpe_test::domain_id(parts.domain);
  const ControllerId controller = cpe_test::controller_id(parts.controller);
  const auto boot = ControllerIncarnationId::from_digest(cpe_test::digest_of(parts.boot));
  const Epoch epoch = Epoch::initial();
  const GrantId grant = GrantId::from_trusted(1);
  const AuthorityScopeSet scopes = cpe_test::scope_set(parts.scopes);
  CPE_REQUIRE(AuthorityClaims::create({}, epoch, controller, boot, grant, scopes).code() == ErrorCode::IdentifierEmpty);
  CPE_REQUIRE(AuthorityClaims::create(domain, {}, controller, boot, grant, scopes).code() == ErrorCode::EpochZero);
  CPE_REQUIRE(AuthorityClaims::create(domain, epoch, {}, boot, grant, scopes).code() == ErrorCode::IdentifierEmpty);
  CPE_REQUIRE(AuthorityClaims::create(domain, epoch, controller, {}, grant, scopes).code() ==
              ErrorCode::InvalidArgument);
  CPE_REQUIRE(AuthorityClaims::create(domain, epoch, controller, boot, {}, scopes).code() ==
              ErrorCode::InvalidArgument);

  cpe_test::TestAuthority fixture;
  CPE_REQUIRE(!fixture.authority().validate_mutation(nothing, authority_grant_scope()).accepted());
  CPE_REQUIRE(!fixture.authority().validate_observation(ObservationAuthority{}, ScopeName{}).accepted());
}

// ---------------------------------------------------------------------------
// What the fencing token covers
// ---------------------------------------------------------------------------

CPE_TEST(contract_token, claims_that_differ_anywhere_have_another_fencing_token) {
  std::vector<Parts> variants(1);
  const auto with = [&variants](auto change) {
    Parts parts;
    change(parts);
    variants.push_back(parts);
  };
  with([](Parts& p) { p.domain = "facility-alph"; });
  with([](Parts& p) { p.domain = "facility-alphaw"; p.controller = "orker-a"; });
  with([](Parts& p) { std::swap(p.domain, p.controller); });
  with([](Parts& p) { p.controller = "Worker-a"; });
  with([](Parts& p) { p.controller = "worker-a1"; });
  with([](Parts& p) { p.epoch = 2; });
  with([](Parts& p) { p.grant = 2; });
  with([](Parts& p) { p.epoch = 2; p.grant = 2; });
  with([](Parts& p) { p.epoch = 256; });
  with([](Parts& p) { p.epoch = std::uint64_t{1} << 32; });
  with([](Parts& p) { p.epoch = kLargest; });
  with([](Parts& p) { p.grant = kLargest; });
  with([](Parts& p) { p.boot = "boot 2"; });
  with([](Parts& p) { p.scopes = {}; });
  with([](Parts& p) { p.scopes = {"facility.a"}; });
  with([](Parts& p) { p.scopes = {"facility.b"}; });
  with([](Parts& p) { p.scopes = {"facility.afacility.b"}; });
  with([](Parts& p) { p.scopes = {"facility.a", "facility.b", "facility.c"}; });
  with([](Parts& p) { p.scopes = {"facility.af", "acility.b"}; });

  std::set<std::string> fences;
  std::set<std::string> digests;
  std::set<std::string> texts;
  for (const Parts& parts : variants) {
    const AuthorityClaims claims = claims_of(parts);
    const MutationAuthority mutation = MutationAuthority::from_claims(claims);
    const ObservationAuthority observation = ObservationAuthority::from_claims(claims);
    CPE_REQUIRE(fences.insert(mutation.fencing_token().to_hex()).second);
    CPE_REQUIRE(fences.insert(observation.fencing_token().to_hex()).second);
    CPE_REQUIRE(digests.insert(mutation.digest().to_hex()).second);
    CPE_REQUIRE(digests.insert(observation.digest().to_hex()).second);
    CPE_REQUIRE(texts.insert(mutation.to_string()).second);
  }
  for (const Parts& lhs : variants) {
    for (const Parts& rhs : variants) {
      CPE_REQUIRE_EQ(claims_of(lhs) == claims_of(rhs), &lhs == &rhs);
    }
  }
}

// ---------------------------------------------------------------------------
// Idempotency keys, revocation targets, names
// ---------------------------------------------------------------------------

CPE_TEST(contract_token, an_idempotency_key_needs_all_of_its_parts_and_orders_by_them) {
  const ControllerId controller = cpe_test::controller_id("worker-a");
  const auto boot = ControllerIncarnationId::from_digest(cpe_test::digest_of("boot"));
  CPE_REQUIRE(IdempotencyKey{}.empty());
  CPE_REQUIRE(IdempotencyKey::create({}, boot, OperationSequence::from_trusted(1)).code() ==
              ErrorCode::IdentifierEmpty);
  CPE_REQUIRE(IdempotencyKey::create(controller, {}, OperationSequence::from_trusted(1)).code() ==
              ErrorCode::InvalidArgument);
  CPE_REQUIRE(IdempotencyKey::create(controller, boot, OperationSequence{}).code() == ErrorCode::InvalidArgument);
  CPE_REQUIRE(OperationSequence::from_value(0, "sequence").code() == ErrorCode::InvalidArgument);

  std::vector<IdempotencyKey> keys;
  for (const char* name : {"worker-a", "worker-b"}) {
    for (const char* text : {"boot", "other boot"}) {
      for (const std::uint64_t sequence : {std::uint64_t{1}, std::uint64_t{2}, kLargest}) {
        const auto key = IdempotencyKey::create(cpe_test::controller_id(name),
                                                ControllerIncarnationId::from_digest(cpe_test::digest_of(text)),
                                                OperationSequence::from_trusted(sequence));
        CPE_REQUIRE(key.has_value());
        CPE_REQUIRE(!key.value().empty());
        CPE_REQUIRE_EQ(key.value().sequence().value(), sequence);
        keys.push_back(key.value());
      }
    }
  }
  std::set<std::string> texts;
  for (std::size_t left = 0; left < keys.size(); ++left) {
    CPE_REQUIRE(texts.insert(keys[left].to_string()).second);
    for (std::size_t right = 0; right < keys.size(); ++right) {
      CPE_REQUIRE_EQ(keys[left] == keys[right], left == right);
      CPE_REQUIRE_EQ((keys[left] <=> keys[right]) == 0, left == right);
      CPE_REQUIRE_EQ(keys[left] < keys[right], keys[right] > keys[left]);
    }
  }
}

CPE_TEST(contract_token, a_revocation_target_names_what_it_was_made_for) {
  const ControllerId controller = cpe_test::controller_id("worker-a");
  const RevocationTarget all = RevocationTarget::controller_all(controller);
  const RevocationTarget through = RevocationTarget::controller_through(controller, IncarnationNumber::from_trusted(4));
  const RevocationTarget grant = RevocationTarget::grant(GrantId::from_trusted(4), controller);
  CPE_REQUIRE(all.kind() == RevocationTargetKind::ControllerIncarnations);
  CPE_REQUIRE(through.kind() == RevocationTargetKind::ControllerIncarnations);
  CPE_REQUIRE(grant.kind() == RevocationTargetKind::Grant);
  CPE_REQUIRE(!all.through_incarnation().has_value());
  CPE_REQUIRE_EQ(through.through_incarnation()->value(), 4u);
  CPE_REQUIRE_EQ(grant.grant()->value(), 4u);
  CPE_REQUIRE(!(all == through));
  CPE_REQUIRE(!(through == grant));
  CPE_REQUIRE(!(all == grant));
  CPE_REQUIRE(all.to_string() != through.to_string());
  CPE_REQUIRE(through.to_string() != grant.to_string());
}

CPE_TEST(contract_token, the_name_of_every_enumeration_value_reads_back) {
  require_names_read_back<AuthorityClass>(max_authority_class, authority_class_token, parse_authority_class);
  require_names_read_back<RevocationTargetKind>(max_revocation_target_kind, revocation_target_kind_token,
                                                parse_revocation_target_kind);
  require_names_read_back<RevocationReason>(max_revocation_reason, revocation_reason_token, parse_revocation_reason);
  require_names_read_back<EpochTransitionReason>(max_epoch_transition_reason, epoch_transition_reason_token,
                                                 parse_epoch_transition_reason);
  require_names_read_back<ProvenanceSourceKind>(max_provenance_source_kind, provenance_source_kind_token,
                                                parse_provenance_source_kind);
  require_names_read_back<IncarnationState>(max_incarnation_state, incarnation_state_token, parse_incarnation_state);
  require_names_read_back<RecoveredStateVerdict>(max_recovered_state_verdict, recovered_state_verdict_token,
                                                 parse_recovered_state_verdict);
}
