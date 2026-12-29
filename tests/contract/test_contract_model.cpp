// Control Plane Epoch 1.0.0 - Summon Software Labs
// Contract: the state machine against a plain model written from the README. The
// model knows nothing of the library: it predicts the answer of every command and
// query, valid or refused, and is compared with the authority after each of them,
// also after a restart.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "test_harness.hpp"
#include "test_support.hpp"

namespace {

using namespace dccp::epoch;
using cpe_test::controller_id;
using cpe_test::DeterministicRandom;
using cpe_test::domain_id;
using cpe_test::Failure;
using cpe_test::scope_name;
using cpe_test::scope_set;
using cpe_test::TestAuthority;

const std::string kDomain = "facility-alpha";
const std::string kRoot = "authority-root";
const std::string kGrantScope = "authority.grant";
const std::string kRevokeScope = "authority.revoke";
const std::string kAdvanceScope = "epoch.advance";

struct Claims {
  bool observation = false;
  std::string domain;
  std::uint64_t epoch = 0;
  std::string controller;
  std::string incarnation;
  std::uint64_t grant = 0;
  std::vector<std::string> scopes;
};

enum class State { Live, Superseded, Revoked };

struct Grant {
  Claims claims;
  std::uint64_t number = 0;
  State state = State::Live;
  std::uint64_t revoked_by = 0;
};

struct Controller {
  std::uint64_t number = 0;
  std::vector<std::string> superseded;  // newest first, at most eight
  std::uint64_t fence = 0;              // highest revoked incarnation, 0 for none
  std::uint64_t first_epoch = 0;
  std::uint64_t latest_epoch = 0;
};

struct Revocation {
  std::string controller;
  std::uint64_t through = 0;
  std::uint64_t grant = 0;
  std::uint64_t epoch = 0;
  std::uint64_t fenced = 0;
  bool replayed = false;
  std::string digest;
};

struct Transition {
  std::uint64_t to = 0;
  std::uint64_t fenced = 0;
  std::uint64_t controllers = 0;
  std::string digest;
};

using Key = std::tuple<std::string, std::string, std::uint64_t>;

struct Outcome {
  std::string command;
  std::string answer;
};

[[nodiscard]] std::string hex_of(const std::string& controller, std::uint64_t number) {
  return ControllerIncarnationId::derive(domain_id(kDomain), controller_id(controller),
                                         IncarnationNumber::from_trusted(number))
      .to_hex();
}

[[nodiscard]] bool holds(const std::vector<std::string>& list, const std::string& entry) {
  return std::find(list.begin(), list.end(), entry) != list.end();
}

[[nodiscard]] std::string join(const std::vector<std::string>& list) {
  std::string text;
  for (const std::string& entry : list) {
    text += entry + "+";
  }
  return text;
}

struct Model {
  std::uint64_t epoch = 1;
  std::uint64_t generation = 1;
  std::uint64_t next_grant = 2;
  std::vector<std::string> declared = cpe_test::default_scopes();
  std::map<std::string, Controller> controllers;
  std::map<std::uint64_t, Grant> grants;
  std::vector<Revocation> revocations;
  std::vector<Transition> transitions;
  std::map<Key, Outcome> outcomes;

  Model() {
    controllers[kRoot] = Controller{1, {}, 0, 1, 1};
    Grant grant;
    grant.claims = Claims{false, kDomain, 1, kRoot, hex_of(kRoot, 1), 1, declared};
    grant.number = 1;
    grants[1] = grant;
    transitions.push_back(Transition{1, 0, 1, std::string()});
  }

  [[nodiscard]] std::uint64_t live(std::optional<bool> observation = std::nullopt) const {
    std::uint64_t count = 0;
    for (const auto& [id, grant] : grants) {
      if (grant.state == State::Live && (!observation.has_value() || grant.claims.observation == *observation)) {
        ++count;
      }
    }
    return count;
  }

  /// The ladder of README section 3, rung by rung.
  [[nodiscard]] ErrorCode ladder(const Claims& token, const std::string& scope) const {
    if (token.domain != kDomain) {
      return ErrorCode::DomainMismatch;
    }
    if (token.epoch > epoch) {
      return ErrorCode::EpochUnknown;
    }
    if (token.epoch < epoch) {
      return ErrorCode::EpochFenced;
    }
    const auto found = grants.find(token.grant);
    if (found == grants.end()) {
      return ErrorCode::UnknownGrant;
    }
    const Grant& grant = found->second;
    if (grant.claims.observation != token.observation) {
      return ErrorCode::AuthorityClassMismatch;
    }
    if (grant.claims.controller != token.controller || grant.claims.incarnation != token.incarnation ||
        grant.claims.scopes != token.scopes) {
      return ErrorCode::ClaimsMismatch;
    }
    if (grant.state == State::Revoked) {
      return ErrorCode::AuthorityRevoked;
    }
    if (grant.state == State::Superseded || grant.number != controllers.at(token.controller).number) {
      return ErrorCode::IncarnationSuperseded;
    }
    return holds(token.scopes, scope) ? ErrorCode::Ok : ErrorCode::ScopeNotGranted;
  }

  [[nodiscard]] ErrorCode incarnation(const std::string& name, const std::string& hex) const {
    const auto found = controllers.find(name);
    if (found == controllers.end()) {
      return ErrorCode::ControllerUnknown;
    }
    if (hex == hex_of(name, found->second.number)) {
      return ErrorCode::Ok;
    }
    return holds(found->second.superseded, hex) ? ErrorCode::IncarnationSuperseded : ErrorCode::IncarnationUnknown;
  }
};

struct Issued {
  Claims claims;
  std::optional<MutationAuthority> mutation;
  std::optional<ObservationAuthority> observation;
};

struct Totals {
  std::map<std::string, std::uint64_t> answers;
  std::uint64_t commits = 0;
};

[[nodiscard]] std::string text_of(const ControllerRegistration& record) {
  return record.controller().str() + " " + record.incarnation_number().to_string() + " " +
         record.incarnation_id().to_hex() + " " + record.epoch().to_string() + " " + record.sequence().to_string() + " " +
         record.provenance().to_string();
}

[[nodiscard]] std::string text_of(const AuthorityGrantView& view) {
  return view.record().to_string() + " " + view.record().record_digest().to_hex() + " " +
         (view.mutation_authority().has_value() ? view.mutation_authority()->to_string()
                                                : view.observation_authority()->to_string());
}

[[nodiscard]] std::string text_of(const EpochTransitionRecord& record) {
  return record.to_string() + " " + record.provenance().to_string() + " " + record.record_digest().to_hex();
}

[[nodiscard]] std::string text_of(const RevocationRecord& record) {
  // The marker is left out: it says of a retry that nothing was fenced anew.
  return record.sequence().to_string() + " " + record.controller().str() + " " + std::to_string(record.fenced_grant_count()) + " " +
         record.record_digest().to_hex();
}

class Run {
 public:
  Run(std::uint64_t seed, std::uint64_t commits) : random_(seed), seed_(seed), commits_(commits) {
    model_.transitions.front().digest = authority().status().transition_chain_head().to_hex();
  }

  void go(Totals& totals) {
    compare(true);
    while (model_.generation < commits_) {
      ++step_;
      const std::uint64_t generation = model_.generation;
      const std::string digest = authority().status().snapshot_digest().to_hex();
      switch (random_.next_below(16)) {
        case 0:
        case 1:
          answer_ = register_controller();
          break;
        case 2:
        case 3:
        case 4:
        case 5:
          answer_ = acquire();
          break;
        case 6:
          answer_ = advance();
          break;
        case 7:
        case 8:
          answer_ = revoke();
          break;
        case 9:
          answer_ = "reopen";
          if (random_.next_below(4) == 0) {
            fixture_.reopen();
          }
          break;
        case 10:
        case 11:
        case 12:
          answer_ = qualify();
          break;
        case 13:
          answer_ = "pages";
          pages();
          break;
        default:
          answer_ = validate();
          break;
      }
      totals.answers[answer_] += 1;
      require((digest == authority().status().snapshot_digest().to_hex()) == (generation == model_.generation),
              "the durable generation must change exactly when a command was accepted");
      compare(generation != model_.generation);
    }
    pages();
    totals.commits += model_.generation;
  }

 private:
  /// Keyed commands that were accepted, to be sent again as a client does that
  /// never saw the answer.
  struct PastRegistration {
    RegisterControllerRequest request;
    std::optional<Key> key;
    std::string command;
  };
  struct PastAcquisition {
    AcquireAuthorityRequest request;
    std::optional<Key> key;
    std::string command;
    Claims claims;
  };
  struct PastAdvancement {
    AdvanceEpochRequest request;
    std::optional<Key> key;
    std::string command;
    Issued token;
  };
  struct PastRevocation {
    RevokeAuthorityRequest request;
    std::optional<Key> key;
    std::string command;
    Issued token;
  };

  [[nodiscard]] ControlPlaneEpochAuthority& authority() { return fixture_.authority(); }

  void require(bool condition, const std::string& what) const {
    if (!condition) {
      throw Failure("seed=" + std::to_string(seed_) + " step=" + std::to_string(step_) + " after " + answer_ + ": " + what);
    }
  }

  void require_code(ErrorCode actual, ErrorCode expected, const std::string& what) const {
    require(actual == expected, what + " gave " + std::string(error_token(actual)) + ", the model says " +
                                    std::string(error_token(expected)));
  }

  [[nodiscard]] bool one_in(std::uint64_t bound) { return random_.next_below(bound) == 0; }

  template <class T>
  [[nodiscard]] const T& any(const std::vector<T>& list) {
    return list[static_cast<std::size_t>(random_.next_below(list.size()))];
  }

  [[nodiscard]] std::string any_controller() {
    return any(std::vector<std::string>{kRoot, kRoot, "alpha", "alpha", "bravo", "bravo", "charlie", "nobody"});
  }

  [[nodiscard]] std::uint64_t current_number(const std::string& name) const {
    const auto found = model_.controllers.find(name);
    return found == model_.controllers.end() ? 1 : found->second.number;
  }

  /// Mostly the current incarnation, sometimes an earlier or a later one.
  [[nodiscard]] std::uint64_t any_number(const std::string& name) {
    const std::uint64_t current = current_number(name);
    return one_in(5) ? 1 + random_.next_below(current + 1) : current;
  }

  [[nodiscard]] std::vector<std::string> any_scopes(bool administrative) {
    std::vector<std::string> scopes;
    const std::size_t pool = administrative ? 3 : model_.declared.size();
    for (std::size_t index = 0; index < pool; ++index) {
      if (one_in(2)) {
        scopes.push_back(model_.declared[index]);
      }
    }
    if (scopes.empty()) {
      scopes.push_back(administrative ? kGrantScope : model_.declared.back());
    }
    if (one_in(25)) {
      scopes.push_back("facility.undeclared");
      std::sort(scopes.begin(), scopes.end());
    }
    return scopes;
  }

  [[nodiscard]] ProvenanceInput any_provenance(const std::string& source, std::string& text) {
    const std::string note = one_in(4) ? "note " + std::to_string(random_.next_below(2)) : std::string();
    std::optional<ExternalRef> external;
    if (one_in(4)) {
      external = ExternalRef::parse("asi", "object-1").value();
    }
    text = source + "|" + note + "|" + (external.has_value() ? external->to_string() : std::string("-"));
    return ProvenanceInput::create(ProvenanceSourceKind::Operator, ProvenanceSourceId::parse(source, "source").value(),
                                   external, note)
        .value();
  }

  [[nodiscard]] Key any_key(const std::string& name, std::uint64_t number) {
    return Key{name, hex_of(name, number), 1 + random_.next_below(6)};
  }

  [[nodiscard]] static IdempotencyKey to_key(const Key& key) {
    return IdempotencyKey::create(controller_id(std::get<0>(key)),
                                  ControllerIncarnationId::from_hex(std::get<1>(key)).value(),
                                  OperationSequence::from_trusted(std::get<2>(key)))
        .value();
  }

  /// What a recorded key says about this command: nothing, a conflict or the answer.
  [[nodiscard]] std::optional<Outcome> recorded(const std::optional<Key>& key) const {
    if (!key.has_value()) {
      return std::nullopt;
    }
    const auto found = model_.outcomes.find(*key);
    return found == model_.outcomes.end() ? std::nullopt : std::optional<Outcome>(found->second);
  }

  /// A token of the run, one with the claims of a real grant changed in one place,
  /// or a fresh administrative one.
  [[nodiscard]] Issued any_token(bool observation) {
    if (!observation && one_in(3)) {
      for (auto grant = model_.grants.rbegin(); grant != model_.grants.rend(); ++grant) {
        if (grant->second.state == State::Live && !grant->second.claims.observation &&
            holds(grant->second.claims.scopes, kGrantScope) && holds(grant->second.claims.scopes, kRevokeScope)) {
          return token_of(grant->second.claims);
        }
      }
    }
    std::vector<Claims> known;
    for (const Claims& claims : issued_) {
      if (claims.observation == observation || one_in(8)) {
        known.push_back(claims);
      }
    }
    Claims claims = known.empty() ? model_.grants.empty() ? issued_.front() : model_.grants.begin()->second.claims
                                  : known[static_cast<std::size_t>(random_.next_below(known.size()))];
    if (one_in(2) && !model_.grants.empty()) {
      const std::size_t position = static_cast<std::size_t>(random_.next_below(model_.grants.size()));
      claims = std::next(model_.grants.begin(), static_cast<std::ptrdiff_t>(position))->second.claims;
    }
    claims.observation = observation;
    if (one_in(4)) {
      switch (random_.next_below(6)) {
        case 0:
          claims.domain = "facility-beta";
          break;
        case 1:
          claims.epoch = 1 + random_.next_below(model_.epoch + 1);
          break;
        case 2:
          claims.controller = any_controller();
          break;
        case 3:
          claims.incarnation = hex_of(claims.controller, any_number(claims.controller));
          break;
        case 4:
          claims.grant = 1 + random_.next_below(model_.next_grant + 1);
          break;
        default:
          claims.scopes = any_scopes(false);
          break;
      }
    }
    return token_of(claims);
  }

  [[nodiscard]] static Issued token_of(const Claims& claims) {
    const AuthorityClaims built =
        AuthorityClaims::create(domain_id(claims.domain), Epoch::from_trusted(claims.epoch),
                                controller_id(claims.controller),
                                ControllerIncarnationId::from_hex(claims.incarnation).value(),
                                GrantId::from_trusted(claims.grant), scope_set(claims.scopes))
            .value();
    Issued token;
    token.claims = claims;
    if (claims.observation) {
      token.observation = ObservationAuthority::from_claims(built);
    } else {
      token.mutation = MutationAuthority::from_claims(built);
    }
    return token;
  }

  /// Runs a command whose answer the model already knows. A refusal is repeated
  /// and must be the same in every word.
  template <class Command>
  auto expect(Command command, ErrorCode expected, const std::string& what) {
    auto outcome = command();
    require_code(outcome.has_value() ? ErrorCode::Ok : outcome.rejection().code(), expected, what);
    if (!outcome.has_value()) {
      const auto again = command();
      require(!again.has_value() && again.rejection().to_string() == outcome.rejection().to_string(),
              what + " was refused in other words the second time");
    }
    answer_ = what + "/" + std::string(error_token(expected));
    return outcome;
  }

  [[nodiscard]] std::string register_controller() {
    std::string name = any(std::vector<std::string>{kRoot, "alpha", "alpha", "bravo", "charlie"});
    std::string provenance;
    RegisterControllerRequest request;
    request.controller = controller_id(name);
    request.provenance = any_provenance(name, provenance);
    std::optional<Key> key;
    if (one_in(2)) {
      key = any_key(name, any_number(name));
      request.idempotency = to_key(*key);
    }
    std::string command = "register " + name + " " + provenance;
    if (!registered_.empty() && one_in(4)) {
      const PastRegistration past = any(registered_);
      name = past.request.controller.str();
      request = past.request;
      key = past.key;
      command = past.command;
    }
    const std::optional<Outcome> known = recorded(key);
    const bool conflict = known.has_value() && known->command != command;
    const auto outcome = expect([&] { return authority().register_controller(request); },
                                conflict ? ErrorCode::IdempotencyConflict : ErrorCode::Ok, "register");
    if (conflict) {
      return answer_;
    }
    require(outcome.value().replayed() == known.has_value(), "the replay marker of a registration is wrong");
    if (known.has_value()) {
      require(text_of(outcome.value()) == known->answer, "a retried registration got another answer");
      return "register/replayed";
    }
    Controller& controller = model_.controllers[name];
    if (controller.number == 0) {
      controller.first_epoch = model_.epoch;
    } else {
      controller.superseded.insert(controller.superseded.begin(), hex_of(name, controller.number));
      controller.superseded.resize(std::min<std::size_t>(controller.superseded.size(), 8));
      for (auto& [id, grant] : model_.grants) {
        if (grant.claims.controller == name && grant.state == State::Live) {
          grant.state = State::Superseded;
        }
      }
    }
    controller.number += 1;
    controller.latest_epoch = model_.epoch;
    model_.generation += 1;
    require(outcome.value().incarnation_number().value() == controller.number &&
                outcome.value().incarnation_id().to_hex() == hex_of(name, controller.number) &&
                outcome.value().epoch().value() == model_.epoch,
            "a registration must name the next incarnation in the current epoch");
    remember(key, command, text_of(outcome.value()));
    if (key.has_value()) {
      registered_.push_back(PastRegistration{request, key, command});
    }
    return answer_;
  }

  [[nodiscard]] std::string acquire() {
    std::string name = any_controller();
    std::string hex = hex_of(name, any_number(name));
    const bool administrative = one_in(2);
    std::string provenance;
    AcquireAuthorityRequest request;
    bool observation = one_in(4);
    request.authority_class = observation ? AuthorityClass::Observation : AuthorityClass::Mutation;
    request.controller = controller_id(name);
    request.incarnation = ControllerIncarnationId::from_hex(hex).value();
    std::vector<std::string> scopes = any_scopes(administrative);
    request.scopes = scope_set(scopes);
    request.provenance = any_provenance(name, provenance);
    std::optional<Claims> sponsor;
    if (!one_in(4)) {
      const Issued token = any_token(false);
      sponsor = token.claims;
      request.sponsor = token.mutation;
    }
    std::optional<Key> key;
    if (one_in(4)) {
      key = Key{name, hex, 1 + random_.next_below(6)};
      request.idempotency = to_key(*key);
    }
    std::string command =
        "acquire " + std::string(observation ? "o " : "m ") + name + " " + hex + " " + join(scopes) + " " + provenance;
    if (!acquired_.empty() && one_in(6)) {
      const PastAcquisition past = any(acquired_);
      name = past.claims.controller;
      hex = past.claims.incarnation;
      observation = past.claims.observation;
      scopes = past.claims.scopes;
      request = past.request;
      key = past.key;
      command = past.command;
    }
    const std::optional<Outcome> known = recorded(key);

    ErrorCode expected = ErrorCode::Ok;
    if (holds(scopes, "facility.undeclared")) {
      expected = ErrorCode::ScopeUnknown;
    } else if (known.has_value()) {
      expected = known->command == command ? ErrorCode::Ok : ErrorCode::IdempotencyConflict;
    } else if (model_.incarnation(name, hex) != ErrorCode::Ok) {
      expected = model_.incarnation(name, hex);
    } else if (model_.controllers.at(name).fence >= model_.controllers.at(name).number) {
      expected = ErrorCode::AuthorityRevoked;
    } else if (name != kRoot || !std::all_of(scopes.begin(), scopes.end(), [](const std::string& scope) {
                 return scope == kGrantScope || scope == kRevokeScope || scope == kAdvanceScope;
               })) {
      expected = sponsor.has_value() ? model_.ladder(*sponsor, kGrantScope) : ErrorCode::SponsorRequired;
    }
    const auto outcome = expect([&] { return authority().acquire_authority(request); }, expected, "acquire");
    if (expected != ErrorCode::Ok) {
      return answer_;
    }
    require(outcome.value().replayed() == known.has_value(), "the replay marker of a grant is wrong");
    if (known.has_value()) {
      require(text_of(outcome.value()) == known->answer, "a retried acquisition got another answer");
      return "acquire/replayed";
    }
    Grant grant;
    grant.claims = Claims{observation, kDomain, model_.epoch, name, hex, model_.next_grant, scopes};
    grant.number = model_.controllers.at(name).number;
    require(outcome.value().record().id().value() == model_.next_grant && !outcome.value().record().revoked(),
            "a new grant must carry the next identifier");
    require(observation ? token_of(grant.claims).observation == outcome.value().observation_authority()
                        : token_of(grant.claims).mutation == outcome.value().mutation_authority(),
            "the token must carry exactly the claims of the grant");
    model_.grants[model_.next_grant] = grant;
    model_.next_grant += 1;
    model_.generation += 1;
    issued_.push_back(grant.claims);
    if (issued_.size() > 40) {
      issued_.erase(issued_.begin());
    }
    remember(key, command, text_of(outcome.value()));
    if (key.has_value()) {
      acquired_.push_back(PastAcquisition{request, key, command, grant.claims});
    }
    return answer_;
  }

  /// The key of a command that presents authority must belong to who presents it.
  [[nodiscard]] std::optional<Key> key_for(const Claims& token) {
    if (!one_in(3)) {
      return std::nullopt;
    }
    if (one_in(6)) {
      return any_key(any_controller(), 1);
    }
    return Key{token.controller, token.incarnation, 1 + random_.next_below(6)};
  }

  [[nodiscard]] ErrorCode key_verdict(const std::optional<Key>& key, const Claims& token, const std::string& command) const {
    if (!key.has_value()) {
      return ErrorCode::Ok;
    }
    if (std::get<0>(*key) != token.controller || std::get<1>(*key) != token.incarnation) {
      return ErrorCode::IdempotencyConflict;
    }
    const std::optional<Outcome> known = recorded(key);
    return known.has_value() && known->command != command ? ErrorCode::IdempotencyConflict : ErrorCode::Ok;
  }

  [[nodiscard]] std::string advance() {
    Issued token = any_token(false);
    std::string provenance;
    AdvanceEpochRequest request;
    std::uint64_t expected_epoch = one_in(5) ? random_.next_below(model_.epoch + 2) : model_.epoch;
    request.expected_current = Epoch::from_trusted(expected_epoch);
    request.authority = *token.mutation;
    request.reason = one_in(2) ? EpochTransitionReason::Fencing : EpochTransitionReason::OperatorRequest;
    request.provenance = any_provenance("operator", provenance);
    std::optional<Key> key = key_for(token.claims);
    if (key.has_value()) {
      request.idempotency = to_key(*key);
    }
    std::string command = "advance " + std::to_string(expected_epoch) + " " +
                          std::string(epoch_transition_reason_token(request.reason)) + " " + provenance;
    if (!advanced_.empty() && one_in(4)) {
      const PastAdvancement past = any(advanced_);
      token = past.token;
      expected_epoch = past.request.expected_current.value();
      request = past.request;
      key = past.key;
      command = past.command;
    }
    ErrorCode expected = key_verdict(key, token.claims, command);
    const std::optional<Outcome> known = expected == ErrorCode::Ok ? recorded(key) : std::nullopt;
    if (expected == ErrorCode::Ok && !known.has_value()) {
      expected = expected_epoch == 0               ? ErrorCode::EpochZero
                 : expected_epoch != model_.epoch ? ErrorCode::EpochConflict
                                                   : model_.ladder(token.claims, kAdvanceScope);
    }
    const auto outcome = expect([&] { return authority().advance_epoch(request); }, expected, "advance");
    if (expected != ErrorCode::Ok) {
      return answer_;
    }
    if (known.has_value()) {
      require(text_of(outcome.value()) == known->answer, "a retried advancement got another answer");
      return "advance/replayed";
    }
    const EpochTransitionRecord& record = outcome.value();
    require(record.base_epoch().value() == model_.epoch && record.new_epoch().value() == model_.epoch + 1 &&
                record.fenced_grant_count() == model_.live() && record.controller_count() == model_.controllers.size() &&
                record.committed_by().str() == token.claims.controller &&
                record.committed_by_grant().value() == token.claims.grant &&
                record.previous_record_digest().to_hex() == model_.transitions.back().digest &&
                record.sequence().value() == model_.transitions.size() + 1,
            "a transition must say what it did");
    model_.transitions.push_back(Transition{model_.epoch + 1, model_.live(), model_.controllers.size(),
                                            record.record_digest().to_hex()});
    model_.epoch += 1;
    model_.grants.clear();
    model_.generation += 1;
    remember(key, command, text_of(record));
    if (key.has_value()) {
      advanced_.push_back(PastAdvancement{request, key, command, token});
    }
    return answer_;
  }

  [[nodiscard]] std::string revoke() {
    Issued token = any_token(false);
    std::string provenance;
    RevokeAuthorityRequest request;
    request.authority = *token.mutation;
    request.reason = one_in(2) ? RevocationReason::Recovery : RevocationReason::OperatorRequest;
    request.provenance = any_provenance("operator", provenance);
    std::string owner = one_in(3) ? any_controller() : any(std::vector<std::string>{"alpha", "bravo", "charlie"});
    std::uint64_t grant_id = 0;
    std::uint64_t through = 0;
    if (one_in(2)) {
      grant_id = 1 + random_.next_below(model_.next_grant);
      if (!model_.grants.empty() && !one_in(4)) {
        const std::size_t position = static_cast<std::size_t>(random_.next_below(model_.grants.size()));
        grant_id = std::next(model_.grants.begin(), static_cast<std::ptrdiff_t>(position))->first;
      }
      const auto found = model_.grants.find(grant_id);
      if (found != model_.grants.end() && !one_in(6)) {
        owner = found->second.claims.controller;
      }
      request.target = RevocationTarget::grant(GrantId::from_trusted(grant_id), controller_id(owner));
    } else if (one_in(3)) {
      request.target = RevocationTarget::controller_all(controller_id(owner));
    } else {
      through = 1 + random_.next_below(current_number(owner) + 1);
      request.target = RevocationTarget::controller_through(controller_id(owner), IncarnationNumber::from_trusted(through));
    }
    std::optional<Key> key = key_for(token.claims);
    if (key.has_value()) {
      request.idempotency = to_key(*key);
    }
    std::string command = "revoke " + owner + " " + std::to_string(through) + " " + std::to_string(grant_id) + " " +
                          std::string(revocation_reason_token(request.reason)) + " " + provenance;
    if (!revoked_.empty() && one_in(5)) {
      const PastRevocation past = any(revoked_);
      token = past.token;
      owner = past.request.target.controller().str();
      grant_id = past.request.target.grant().has_value() ? past.request.target.grant()->value() : 0;
      through = past.request.target.through_incarnation().has_value() ? past.request.target.through_incarnation()->value() : 0;
      request = past.request;
      key = past.key;
      command = past.command;
    }
    ErrorCode expected = key_verdict(key, token.claims, command);
    const std::optional<Outcome> known = expected == ErrorCode::Ok ? recorded(key) : std::nullopt;
    const auto target = model_.grants.find(grant_id);
    if (expected == ErrorCode::Ok && !known.has_value()) {
      expected = model_.ladder(token.claims, kRevokeScope);
      const bool exists = grant_id != 0 ? target != model_.grants.end() && target->second.claims.controller == owner
                                        : model_.controllers.count(owner) != 0;
      if (expected == ErrorCode::Ok && !exists) {
        expected = ErrorCode::RevocationUnknownTarget;
      }
    }
    const auto outcome = expect([&] { return authority().revoke_authority(request); }, expected, "revoke");
    if (expected != ErrorCode::Ok) {
      return answer_;
    }
    const RevocationRecord& record = outcome.value();
    if (known.has_value()) {
      require(record.replayed() && text_of(record) == known->answer, "a retried revocation got another answer");
      return "revoke/replayed";
    }
    Revocation revocation;
    revocation.controller = owner;
    revocation.grant = grant_id;
    revocation.epoch = model_.epoch;
    const std::uint64_t sequence = model_.revocations.size() + 1;
    if (grant_id != 0) {
      revocation.replayed = target->second.state != State::Live;
      if (!revocation.replayed) {
        target->second.state = State::Revoked;
        target->second.revoked_by = sequence;
        revocation.fenced = 1;
      }
    } else {
      Controller& controller = model_.controllers.at(owner);
      revocation.through = through == 0 ? controller.number : through;
      revocation.replayed = controller.fence >= revocation.through;
      controller.fence = std::max(controller.fence, revocation.through);
      for (auto& [id, grant] : model_.grants) {
        if (grant.claims.controller == owner && grant.state == State::Live && grant.number <= revocation.through) {
          grant.state = State::Revoked;
          grant.revoked_by = sequence;
          revocation.fenced += 1;
        }
      }
    }
    require(record.previous_record_digest().to_hex() ==
                (model_.revocations.empty() ? Sha256Digest::zero().to_hex() : model_.revocations.back().digest),
            "a revocation must link to the one before");
    revocation.digest = record.record_digest().to_hex();
    model_.revocations.push_back(revocation);
    require_revocation(record, model_.revocations.size());
    model_.generation += 1;
    remember(key, command, text_of(record));
    if (key.has_value()) {
      revoked_.push_back(PastRevocation{request, key, command, token});
    }
    return answer_;
  }

  void require_revocation(const RevocationRecord& record, std::uint64_t sequence) const {
    const Revocation& expected = model_.revocations[static_cast<std::size_t>(sequence - 1)];
    require(record.sequence().value() == sequence && record.controller().str() == expected.controller &&
                (record.through_incarnation().has_value() ? record.through_incarnation()->value() : 0) == expected.through &&
                (record.grant().has_value() ? record.grant()->value() : 0) == expected.grant &&
                record.epoch().value() == expected.epoch && record.fenced_grant_count() == expected.fenced &&
                record.replayed() == expected.replayed && record.record_digest().to_hex() == expected.digest,
            "revocation " + std::to_string(sequence) + " does not say what it did: " + record.to_string());
  }

  void remember(const std::optional<Key>& key, const std::string& command, const std::string& answer) {
    if (key.has_value()) {
      model_.outcomes[*key] = Outcome{command, answer};
    }
  }

  [[nodiscard]] std::string validate() {
    const bool observation = one_in(3);
    const Issued token = any_token(observation);
    const std::string scope = any(std::vector<std::string>{kGrantScope, kRevokeScope, kAdvanceScope, "facility.inventory",
                                                           "facility.topology", "facility.undeclared"});
    const ErrorCode expected = model_.ladder(token.claims, scope);
    const ValidationOutcome outcome = observation
                                          ? authority().validate_observation(*token.observation, scope_name(scope))
                                          : authority().validate_mutation(*token.mutation, scope_name(scope));
    require_code(outcome.code(), expected, "validate");
    return "validate/" + std::string(error_token(expected));
  }

  [[nodiscard]] std::string qualify() {
    const std::string name = any_controller();
    const std::uint64_t number = any_number(name);
    const std::string hex = hex_of(name, number);
    const std::string domain = one_in(12) ? std::string("facility-beta") : kDomain;
    const std::uint64_t epoch = one_in(2) ? model_.epoch : 1 + random_.next_below(model_.epoch + 1);
    const std::string scope = any(model_.declared);
    const RecoveredStateClaim claim =
        RecoveredStateClaim::create(domain_id(domain), Epoch::from_trusted(epoch), controller_id(name),
                                    ControllerIncarnationId::from_hex(hex).value(), scope_name(scope),
                                    cpe_test::digest_of("content"))
            .value();
    const RecoveryQualification answer = authority().qualify_recovered_state(claim).value();

    const auto found = model_.controllers.find(name);
    const ErrorCode known = model_.incarnation(name, hex);
    bool covered = false;
    for (const auto& [id, grant] : model_.grants) {
      covered = covered || (grant.state == State::Live && grant.claims.controller == name &&
                            holds(grant.claims.scopes, scope));
    }
    ErrorCode expected = ErrorCode::Ok;
    if (domain != kDomain) {
      expected = ErrorCode::RecoveredRejectedDomainMismatch;
    } else if (epoch > model_.epoch) {
      expected = ErrorCode::RecoveredRejectedFutureEpoch;
    } else if (known == ErrorCode::ControllerUnknown || known == ErrorCode::IncarnationUnknown) {
      expected = ErrorCode::RecoveredRejectedUnknownIncarnation;
    } else if (known == ErrorCode::IncarnationSuperseded || found->second.fence >= found->second.number) {
      expected = ErrorCode::RecoveredSuperseded;
    } else if (epoch < found->second.latest_epoch) {
      expected = ErrorCode::RecoveredRejectedUnknownIncarnation;  // it did not exist yet
    } else if (epoch == model_.epoch) {
      expected = covered ? ErrorCode::RecoveredCurrent : ErrorCode::RecoveredRejectedNoAuthority;
    } else {
      expected = covered ? ErrorCode::RecoveredNeedsReconciliation : ErrorCode::RecoveredStale;
    }
    require_code(answer.code(), expected, "qualify");
    require(answer.usable_as_current() == (expected == ErrorCode::RecoveredCurrent), "a verdict contradicts its code");
    require(answer.requires_revalidation() ==
                (expected == ErrorCode::RecoveredStale || expected == ErrorCode::RecoveredNeedsReconciliation),
            "a verdict asks for a revalidation it does not need, or the other way round");
    const bool needs_grant = expected == ErrorCode::RecoveredCurrent || expected == ErrorCode::RecoveredNeedsReconciliation;
    require(answer.matching_grant().has_value() == needs_grant, "a verdict names a grant it does not have");
    if (needs_grant) {
      const Grant& grant = model_.grants.at(answer.matching_grant()->value());
      require(grant.state == State::Live && grant.claims.controller == name && holds(grant.claims.scopes, scope),
              "the matching grant does not cover the claim");
    }
    return "qualify/" + std::string(error_token(expected));
  }

  /// Reads every ledger in pages of a random size and compares each record.
  void pages() {
    const std::size_t limit = 1 + static_cast<std::size_t>(random_.next_below(one_in(3) ? max_page_size : 5));
    std::uint64_t next = 1;
    while (next <= model_.revocations.size()) {
      RevocationQuery query;
      query.from_sequence = RevocationSequence::from_trusted(next);
      query.limit = limit;
      const RevocationPage page = authority().revocations(query).value();
      require(page.total_count() == model_.revocations.size() && page.trimmed_count() == 0 &&
                  page.chain_head().to_hex() == model_.revocations.back().digest &&
                  page.records().size() == std::min<std::size_t>(limit, model_.revocations.size() - (next - 1)),
              "a page of revocations is wrong");
      for (const RevocationRecord& record : page.records()) {
        require_revocation(record, next);
        next += 1;
      }
    }
    next = 1;
    while (next <= model_.transitions.size()) {
      HistoryQuery query;
      query.from_sequence = TransitionSequence::from_trusted(next);
      query.limit = limit;
      const EpochHistoryPage page = authority().history(query).value();
      require(page.total_count() == model_.transitions.size() &&
                  page.chain_head().to_hex() == model_.transitions.back().digest &&
                  page.records().size() == std::min<std::size_t>(limit, model_.transitions.size() - (next - 1)),
              "a page of transitions is wrong");
      for (const EpochTransitionRecord& record : page.records()) {
        const Transition& expected = model_.transitions[static_cast<std::size_t>(next - 1)];
        require(record.sequence().value() == next && record.new_epoch().value() == expected.to &&
                    record.fenced_grant_count() == expected.fenced && record.controller_count() == expected.controllers &&
                    record.record_digest().to_hex() == expected.digest,
                "a transition is wrong");
        next += 1;
      }
    }
    std::vector<std::uint64_t> seen;
    GrantQuery query;
    query.limit = limit;
    while (true) {
      const GrantPage page = authority().grants(query).value();
      require(page.total_count() == model_.grants.size() && page.epoch().value() == model_.epoch, "a page of grants is wrong");
      if (page.records().empty()) {
        break;
      }
      for (const AuthorityGrantRecord& record : page.records()) {
        seen.push_back(record.id().value());
        const auto found = model_.grants.find(seen.back());
        require(found != model_.grants.end(), "a grant the model does not know");
        const Grant& expected = found->second;
        require(record.controller().str() == expected.claims.controller &&
                    record.incarnation().to_hex() == expected.claims.incarnation &&
                    record.incarnation_number().value() == expected.number && record.epoch().value() == model_.epoch &&
                    (record.authority_class() == AuthorityClass::Observation) == expected.claims.observation &&
                    record.scopes() == scope_set(expected.claims.scopes) &&
                    record.revoked() == (expected.state == State::Revoked) &&
                    (!record.revoked() || record.revoked_by_sequence()->value() == expected.revoked_by),
                "grant " + record.to_string() + " is wrong");
      }
      query.from_grant = GrantId::from_trusted(seen.back() + 1);
    }
    require(seen.size() == model_.grants.size() && std::is_sorted(seen.begin(), seen.end()),
            "the pages of grants do not join to the ledger");
  }

  void compare(bool records) {
    const AuthorityStatus status = authority().status();
    require(status.epoch().value() == model_.epoch && status.durable_generation().value() == model_.generation &&
                status.controller_count() == model_.controllers.size() && status.live_grant_count() == model_.live() &&
                status.observation_grant_count() == model_.live(true) && status.mutation_grant_count() == model_.live(false) &&
                status.transition_count() == model_.transitions.size() &&
                status.revocation_count() == model_.revocations.size() &&
                status.idempotency_record_count() == model_.outcomes.size() &&
                status.transition_chain_head().to_hex() == model_.transitions.back().digest,
            "the status differs from the model: " + status.to_string());
    const AuthorityAccounting accounting = authority().accounting();
    require(accounting.grant_records() == model_.grants.size() && accounting.live_grant_records() == model_.live() &&
                accounting.controller_records() == model_.controllers.size() &&
                accounting.transition_records_retained() == model_.transitions.size() &&
                accounting.revocation_records_retained() == model_.revocations.size() &&
                accounting.idempotency_records() == model_.outcomes.size() && accounting.idempotency_records_evicted() == 0,
            "the accounting does not close: " + accounting.to_string());
    if (!records) {
      return;
    }
    for (const auto& [name, expected] : model_.controllers) {
      const ControllerRecord record = authority().controller_record(controller_id(name)).value();
      const std::uint64_t fence =
          record.revocation_through_incarnation().has_value() ? record.revocation_through_incarnation()->value() : 0;
      require(record.incarnation_number().value() == expected.number && record.registration_count() == expected.number &&
                  record.incarnation_id().to_hex() == hex_of(name, expected.number) && fence == expected.fence &&
                  record.first_registered_epoch().value() == expected.first_epoch &&
                  record.latest_registered_epoch().value() == expected.latest_epoch,
              "the record of " + name + " is wrong: " + record.to_string());
      require(record.incarnation_state() ==
                  (expected.fence >= expected.number ? IncarnationState::Revoked : IncarnationState::Current),
              "the state of " + name + " contradicts its fence: " + record.to_string());
    }
  }

  TestAuthority fixture_;
  DeterministicRandom random_;
  Model model_;
  std::uint64_t seed_;
  std::uint64_t commits_;
  std::uint64_t step_ = 0;
  std::string answer_ = "initialization";
  std::vector<PastRegistration> registered_;
  std::vector<PastAcquisition> acquired_;
  std::vector<PastAdvancement> advanced_;
  std::vector<PastRevocation> revoked_;
  std::vector<Claims> issued_{Claims{false, kDomain, 1, kRoot, hex_of(kRoot, 1), 1, cpe_test::default_scopes()}};
};

#if defined(__SANITIZE_ADDRESS__) || !defined(NDEBUG)
constexpr std::uint64_t kCommits = 50;
#else
constexpr std::uint64_t kCommits = 100;
#endif

}  // namespace

CPE_TEST(contract_model, every_answer_is_the_one_the_documents_predict) {
  Totals totals;
  for (std::uint64_t seed = 1; seed <= 6; ++seed) {
    Run run(seed * 0x9E3779B97F4A7C15ull, kCommits);
    run.go(totals);
  }
  // The run met every answer it is meant to check.
  for (const std::string_view answer :
       {"register/ok", "register/replayed", "register/idempotency.conflict", "acquire/ok", "acquire/replayed", "acquire/controller.unknown",
        "acquire/incarnation.superseded", "acquire/authority.sponsor_required", "acquire/authority.scope_unknown",
        "acquire/authority.revoked", "acquire/authority.scope_not_granted", "acquire/epoch.fenced", "advance/ok", "advance/replayed",
        "advance/epoch.conflict", "revoke/ok", "revoke/replayed", "revoke/revocation.unknown_target", "validate/ok",
        "validate/epoch.fenced", "validate/authority.unknown_grant", "validate/authority.class_mismatch",
        "validate/authority.claims_mismatch", "validate/authority.revoked", "validate/incarnation.superseded",
        "validate/authority.scope_not_granted", "validate/authority.domain_mismatch", "qualify/recovery.current",
        "qualify/recovery.stale", "qualify/recovery.superseded", "qualify/recovery.needs_reconciliation",
        "qualify/recovery.rejected_no_authority", "qualify/recovery.rejected_unknown_incarnation",
        "qualify/recovery.rejected_future_epoch", "qualify/recovery.rejected_domain_mismatch"}) {
    CPE_REQUIRE_MSG(totals.answers.count(std::string(answer)) != 0, "the run never met " + std::string(answer));
  }
}
