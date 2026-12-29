// Control Plane Epoch 1.0.0 - Summon Software Labs
// Suite: contract_values.
//
// The values every record is made of: provenance, text, identifiers, digests and
// the outcome catalogue. Whatever a constructor accepts can be stored and read
// again; everything else is refused where it comes in.
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "test_harness.hpp"
#include "test_support.hpp"

namespace {

using namespace cpe_test;
using namespace dccp::epoch;

[[nodiscard]] std::string text_of(std::initializer_list<unsigned int> values) {
  std::string text;
  for (const unsigned int value : values) {
    text.push_back(static_cast<char>(static_cast<unsigned char>(value)));
  }
  return text;
}

[[nodiscard]] ProvenanceSourceId source_id() { return ProvenanceSourceId::parse("operator", "source").value(); }

/// Commits a registration with that provenance when the constructor let it
/// through, then opens the store again: an accepted value must be readable.
void store_and_reopen(TestAuthority& fixture, const Result<ProvenanceInput>& created) {
  if (created.has_value()) {
    RegisterControllerRequest request;
    request.controller = controller_id("worker-a");
    request.provenance = created.value();
    (void)fixture.authority().register_controller(std::move(request));
  }
  fixture.reopen();
}

/// SHA-256 written down from FIPS 180-4 alone: the constants come from the roots
/// of the primes, and the whole padded message is built before it is hashed.
[[nodiscard]] std::string reference_sha256(const std::vector<unsigned char>& message) {
  std::array<std::uint32_t, 64> constants{};
  std::array<std::uint32_t, 8> state{};
  const auto fraction = [](double root) {
    return static_cast<std::uint32_t>((root - std::floor(root)) * 4294967296.0);
  };
  std::size_t found = 0;
  for (unsigned int candidate = 2; found < constants.size(); ++candidate) {
    bool prime = true;
    for (unsigned int divisor = 2; divisor * divisor <= candidate; ++divisor) {
      prime = prime && candidate % divisor != 0;
    }
    if (!prime) {
      continue;
    }
    if (found < state.size()) {
      state[found] = fraction(std::sqrt(static_cast<double>(candidate)));
    }
    constants[found] = fraction(std::cbrt(static_cast<double>(candidate)));
    ++found;
  }

  std::vector<unsigned char> padded = message;
  padded.push_back(0x80);
  while (padded.size() % 64 != 56) {
    padded.push_back(0);
  }
  const std::uint64_t bits = static_cast<std::uint64_t>(message.size()) * 8u;
  for (int shift = 56; shift >= 0; shift -= 8) {
    padded.push_back(static_cast<unsigned char>((bits >> shift) & 0xFFu));
  }

  const auto turn = [](std::uint32_t value, unsigned int count) {
    return (value >> count) | (value << (32u - count));
  };
  for (std::size_t block = 0; block < padded.size(); block += 64) {
    std::array<std::uint32_t, 64> words{};
    for (std::size_t index = 0; index < 64; ++index) {
      if (index < 16) {
        for (std::size_t part = 0; part < 4; ++part) {
          words[index] = (words[index] << 8) | padded[block + index * 4 + part];
        }
      } else {
        const std::uint32_t low = words[index - 15];
        const std::uint32_t high = words[index - 2];
        words[index] = words[index - 16] + (turn(low, 7) ^ turn(low, 18) ^ (low >> 3)) + words[index - 7] +
                       (turn(high, 17) ^ turn(high, 19) ^ (high >> 10));
      }
    }
    std::array<std::uint32_t, 8> v = state;
    for (std::size_t index = 0; index < 64; ++index) {
      const std::uint32_t first = v[7] + (turn(v[4], 6) ^ turn(v[4], 11) ^ turn(v[4], 25)) +
                                  ((v[4] & v[5]) ^ (~v[4] & v[6])) + constants[index] + words[index];
      const std::uint32_t second =
          (turn(v[0], 2) ^ turn(v[0], 13) ^ turn(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
      v = {first + second, v[0], v[1], v[2], v[3] + first, v[4], v[5], v[6]};
    }
    for (std::size_t index = 0; index < 8; ++index) {
      state[index] += v[index];
    }
  }

  std::string text;
  for (const std::uint32_t word : state) {
    for (int shift = 28; shift >= 0; shift -= 4) {
      text.push_back("0123456789abcdef"[(word >> shift) & 0xFu]);
    }
  }
  return text;
}

/// Well-formed UTF-8 by table 3-7 of the Unicode standard.
[[nodiscard]] bool reference_utf8(const std::string& text) {
  std::size_t index = 0;
  const auto at = [&text](std::size_t position) {
    return position < text.size() ? static_cast<unsigned int>(static_cast<unsigned char>(text[position])) : 0u;
  };
  const auto within = [](unsigned int value, unsigned int low, unsigned int high) {
    return value >= low && value <= high;
  };
  while (index < text.size()) {
    const unsigned int lead = at(index);
    const unsigned int second = at(index + 1);
    if (lead <= 0x7F) {
      index += 1;
    } else if (within(lead, 0xC2, 0xDF) && within(second, 0x80, 0xBF)) {
      index += 2;
    } else if (within(lead, 0xE0, 0xEF) &&
               within(second, lead == 0xE0 ? 0xA0u : 0x80u, lead == 0xED ? 0x9Fu : 0xBFu) &&
               within(at(index + 2), 0x80, 0xBF)) {
      index += 3;
    } else if (within(lead, 0xF0, 0xF4) &&
               within(second, lead == 0xF0 ? 0x90u : 0x80u, lead == 0xF4 ? 0x8Fu : 0xBFu) &&
               within(at(index + 2), 0x80, 0xBF) && within(at(index + 3), 0x80, 0xBF)) {
      index += 4;
    } else {
      return false;
    }
  }
  return true;
}

}  // namespace

CPE_TEST(contract_values, a_provenance_of_unknown_kind_never_reaches_the_store) {
  TestAuthority fixture;
  std::string accepted;
  for (const std::uint32_t kind : {0u, 6u, 99u, 0xFFFFFFFFu}) {
    const Result<ProvenanceInput> created =
        ProvenanceInput::create(static_cast<ProvenanceSourceKind>(kind), source_id(), std::nullopt, "");
    store_and_reopen(fixture, created);
    accepted += created.has_value() ? std::to_string(kind) + " " : std::string();
    CPE_REQUIRE(created.has_value() || created.code() == ErrorCode::InvalidArgument);
  }
  CPE_REQUIRE_MSG(accepted.empty(), "accepted kinds " + accepted);
  for (std::uint32_t kind = 1; kind <= max_provenance_source_kind; ++kind) {
    const Result<ProvenanceInput> created =
        ProvenanceInput::create(static_cast<ProvenanceSourceKind>(kind), source_id(), std::nullopt, "");
    CPE_REQUIRE(created.has_value());
    store_and_reopen(fixture, created);
  }
}

CPE_TEST(contract_values, a_provenance_with_an_empty_external_reference_never_reaches_the_store) {
  TestAuthority fixture;
  const Result<ProvenanceInput> created =
      ProvenanceInput::create(ProvenanceSourceKind::Operator, source_id(), ExternalRef(), "");
  store_and_reopen(fixture, created);
  CPE_REQUIRE(!created.has_value());
  CPE_REQUIRE_EQ(created.code(), ErrorCode::ExternalReferenceInvalid);

  const Result<ExternalRef> reference = ExternalRef::parse("asi", "rack-3:slot-7");
  CPE_REQUIRE(reference.has_value());
  const Result<ProvenanceInput> stored =
      ProvenanceInput::create(ProvenanceSourceKind::Operator, source_id(), reference.value(), "");
  CPE_REQUIRE(stored.has_value());
  store_and_reopen(fixture, stored);
  const Result<ControllerRecord> record = fixture.authority().controller_record(controller_id("worker-a"));
  CPE_REQUIRE(record.has_value());
  CPE_REQUIRE(record.value().latest_registration_provenance().external() == reference.value());
}

CPE_TEST(contract_values, free_text_takes_no_control_character_of_either_range) {
  for (unsigned int value = 0; value <= 0x9F; ++value) {
    if (value >= 0x20 && value < 0x7F) {
      continue;
    }
    const std::string control = value < 0x80 ? text_of({value}) : text_of({0xC2, value});
    const std::string text = "ab" + control + "cd";
    const Result<std::string> validated = validate_text(text, 16, "note");
    CPE_REQUIRE_MSG(!validated.has_value(), "accepted the control character " + std::to_string(value));
    CPE_REQUIRE_EQ(validated.code(), ErrorCode::TextControlCharacter);
    CPE_REQUIRE_EQ(validated.rejection().detail(),
                   std::string("note contains a control character at byte offset 2"));
    CPE_REQUIRE(!ProvenanceInput::create(ProvenanceSourceKind::Operator, source_id(), std::nullopt, text).has_value());
    CPE_REQUIRE(!ExternalRef::parse("asi", text).has_value());
  }
  // The neighbours of the range are ordinary characters.
  for (const std::string& text : {text_of({0xC2, 0xA0}), text_of({0xC3, 0x80}), text_of({0xC3, 0x9F}),
                                  text_of({0xE2, 0x82, 0xAC}), text_of({0xDF, 0x80}), std::string("~")}) {
    CPE_REQUIRE(validate_text(text, 16, "note").has_value());
  }
}

CPE_TEST(contract_values, text_encoding_agrees_with_the_unicode_table) {
  for (unsigned int first = 0; first < 256; ++first) {
    CPE_REQUIRE_EQ(is_valid_utf8(text_of({first})), reference_utf8(text_of({first})));
    for (unsigned int second = 0; second < 256; ++second) {
      const std::string pair = text_of({first, second});
      CPE_REQUIRE_MSG(is_valid_utf8(pair) == reference_utf8(pair), std::to_string(first) + " " + std::to_string(second));
      for (const unsigned int third : {0x00u, 0x7Fu, 0x80u, 0xBFu, 0xC0u, 0xC2u}) {
        const std::string three = text_of({first, second, third});
        CPE_REQUIRE_MSG(is_valid_utf8(three) == reference_utf8(three),
                        std::to_string(first) + " " + std::to_string(second) + " " + std::to_string(third));
        for (const unsigned int fourth : {0x41u, 0x80u, 0xBFu, 0xC0u}) {
          const std::string four = text_of({first, second, third, fourth});
          CPE_REQUIRE_MSG(is_valid_utf8(four) == reference_utf8(four),
                          std::to_string(first) + " " + std::to_string(second) + " " + std::to_string(third) + " " +
                              std::to_string(fourth));
        }
      }
    }
  }
}

CPE_TEST(contract_values, digests_agree_with_the_standard_for_every_length_and_split) {
  DeterministicRandom random(0x222B0002ull);
  std::vector<unsigned char> message;
  std::vector<std::byte> bytes;
  for (std::size_t length = 0; length <= 330; ++length) {
    const std::string expected = reference_sha256(message);
    CPE_REQUIRE_MSG(sha256(std::span<const std::byte>(bytes)).to_hex() == expected, "length " + std::to_string(length));
    Sha256 hasher;
    std::size_t offset = 0;
    while (offset < bytes.size()) {
      const std::size_t piece = static_cast<std::size_t>(random.next_below(71));
      const std::size_t taken = piece < bytes.size() - offset ? piece : bytes.size() - offset;
      hasher.update(std::span<const std::byte>(bytes.data() + offset, taken));
      offset += taken;
    }
    CPE_REQUIRE_MSG(hasher.finish().to_hex() == expected, "pieces of " + std::to_string(length));
    CPE_REQUIRE_THROWS_CODE(hasher.finish(), ErrorCode::InvariantViolation);
    CPE_REQUIRE_THROWS_CODE((hasher.update(std::string_view("x")), 0), ErrorCode::InvariantViolation);
    const auto next = static_cast<unsigned char>(random.next_below(256));
    message.push_back(next);
    bytes.push_back(static_cast<std::byte>(next));
  }
  CPE_REQUIRE_EQ(sha256(std::string_view("abc")).to_hex(),
                 std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
}

CPE_TEST(contract_values, every_number_of_the_catalogue_has_one_token_that_reads_back) {
  std::set<std::string> tokens;
  std::size_t known = 0;
  for (std::uint32_t number = 0; number < 3000; ++number) {
    const auto code = static_cast<ErrorCode>(number);
    const std::string token(error_token(code));
    if (token == "internal.unknown_code") {
      CPE_REQUIRE(!error_retryable(code));
      continue;
    }
    ++known;
    CPE_REQUIRE_MSG(tokens.insert(token).second, "token used twice: " + token);
    const Result<ErrorCode> parsed = parse_error_code(token);
    CPE_REQUIRE_MSG(parsed.has_value() && parsed.value() == code, "token does not read back: " + token);
  }
  CPE_REQUIRE_EQ(known, std::size_t{102});

  // The table of README section 5.
  for (const std::string_view token :
       {"authority.domain_mismatch", "authority.token_tampered", "authority.token_malformed", "authority.unknown_grant",
        "authority.class_mismatch", "authority.claims_mismatch", "authority.revoked", "authority.scope_not_granted",
        "authority.scope_unknown", "authority.sponsor_required", "epoch.unknown", "epoch.fenced", "epoch.zero",
        "controller.unknown", "incarnation.superseded", "incarnation.unknown", "idempotency.conflict",
        "recovery.current", "recovery.stale", "recovery.superseded", "recovery.needs_reconciliation",
        "recovery.rejected_future_epoch", "recovery.rejected_unknown_incarnation", "recovery.rejected_no_authority",
        "recovery.rejected_domain_mismatch", "persistence.floor_missing", "persistence.asserted_epoch_floor_required",
        "persistence.asserted_epoch_floor_too_low", "integrity.generation_below_floor", "integrity.digest_mismatch",
        "integrity.truncated", "integrity.chain_broken", "protocol.frame_too_large", "protocol.frame_digest_mismatch",
        "internal.unsupported_operation"}) {
    const Result<ErrorCode> code = parse_error_code(token);
    CPE_REQUIRE_MSG(code.has_value() && !error_retryable(code.value()), std::string(token));
  }
  for (const std::string_view token : {"epoch.conflict", "persistence.store_locked", "server.stopping"}) {
    const Result<ErrorCode> code = parse_error_code(token);
    CPE_REQUIRE_MSG(code.has_value() && error_retryable(code.value()), std::string(token));
  }
}
