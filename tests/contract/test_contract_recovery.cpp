// Recovery policies and the floor rule (README section 4) for every combination of
// sound, damaged and missing files, and repairs that end half way.
#include "store_cases.hpp"

#include <algorithm>

using namespace store_cases;

namespace {

/// The files of one store with two epochs behind it.
struct Files {
  std::string live;
  std::string previous;
  std::string floor;
  std::uint64_t epoch = 0;
  std::uint64_t generation = 0;
};

/// The last commit is an advancement, so the retained generation is one epoch behind.
Files sound_files() {
  cpe_test::TestAuthority fixture;
  (void)fixture.register_controller("ctrl-a");
  (void)fixture.advance(Epoch::initial(), fixture.root_authority());
  Files files;
  files.epoch = fixture.authority().status().epoch().value();
  files.generation = fixture.authority().status().durable_generation().value();
  fixture.close();
  files.live = read_text(live_of(fixture.store()));
  files.previous = read_text(previous_of(fixture.store()));
  files.floor = read_text(floor_of(fixture.store()));
  return files;
}

enum class State { Sound, Damaged, Missing };
enum class Floor { AtLive, AtPrevious, Above, Damaged, Missing };

void place(const fs::path& path, const std::string& bytes, State state) {
  if (state != State::Missing) {
    write_text(path, state == State::Damaged ? flipped(bytes) : bytes);
  }
}

}  // namespace

CPE_TEST(contract_recovery, every_combination_of_damage_is_opened_repaired_or_refused_as_the_policy_says) {
  const Files files = sound_files();
  const detail::FloorData sound_floor = detail::decode_floor(envelope_of(files.floor).payload);
  const std::uint64_t previous_epoch = envelope_of(files.previous).epoch;
  const std::uint64_t previous_generation = envelope_of(files.previous).generation;
  CPE_REQUIRE(previous_epoch + 1 == files.epoch && previous_generation + 1 == files.generation);

  int opened = 0;
  int refused = 0;
  for (const State live : {State::Sound, State::Damaged, State::Missing}) {
    for (const State previous : {State::Sound, State::Damaged, State::Missing}) {
      for (const Floor floor : {Floor::AtLive, Floor::AtPrevious, Floor::Above, Floor::Damaged, Floor::Missing}) {
        for (int way = 0; way < 4; ++way) {
          const bool writes = way != 3;
          const RecoveryPolicy policy = way == 1   ? RecoveryPolicy::AdoptPreviousGeneration
                                        : way == 2 ? RecoveryPolicy::ReinitializeDomain
                                                   : RecoveryPolicy::RefuseOnDamage;
          const std::string label = "live " + std::to_string(static_cast<int>(live)) + " previous " +
                                    std::to_string(static_cast<int>(previous)) + " floor " +
                                    std::to_string(static_cast<int>(floor)) + " way " + std::to_string(way);
          cpe_test::TempDirectory temporary;
          const fs::path& store = temporary.path();
          place(live_of(store), files.live, live);
          place(previous_of(store), files.previous, previous);
          detail::FloorData bound = sound_floor;
          if (floor == Floor::AtPrevious) {
            bound.epoch = previous_epoch;
            bound.generation = previous_generation;
          } else if (floor == Floor::Above) {
            bound.epoch += 3;
            bound.generation += 5;
          }
          const bool bounded = floor != Floor::Damaged && floor != Floor::Missing;
          if (floor != Floor::Missing) {
            write_text(floor_of(store), bounded ? floor_text(bound) : flipped(files.floor));
          }
          const auto before = content_of(store);

          // The rules of the README, written down once more.
          const auto within = [&](std::uint64_t epoch, std::uint64_t generation) {
            return bounded && epoch >= bound.epoch && generation >= bound.generation;
          };
          const bool usable = live == State::Sound && within(files.epoch, files.generation);
          std::optional<ErrorCode> expected;
          RecoveryOutcome outcome = writes ? RecoveryOutcome::OpenedClean : RecoveryOutcome::ReadOnlyInspection;
          bool initialized = usable;
          if (usable) {
            // Nothing to repair, whatever the policy.
          } else if (writes && policy == RecoveryPolicy::ReinitializeDomain) {
            outcome = RecoveryOutcome::ReinitializedDamagedStore;
            if (!bounded && live != State::Sound && previous != State::Sound) {
              expected = ErrorCode::AssertedEpochFloorRequired;
            }
          } else if (writes && policy == RecoveryPolicy::AdoptPreviousGeneration && previous == State::Sound) {
            outcome = RecoveryOutcome::AdoptedPreviousGeneration;
            initialized = true;
            if (!within(previous_epoch, previous_generation)) {
              expected = bounded ? ErrorCode::GenerationBelowFloor : ErrorCode::FloorMissing;
            }
          } else if (live == State::Sound) {
            expected = bounded ? ErrorCode::GenerationBelowFloor : ErrorCode::FloorMissing;
          } else if (live == State::Damaged) {
            expected = ErrorCode::DigestMismatch;
          } else if (previous != State::Missing) {
            expected = previous == State::Sound ? ErrorCode::SnapshotMissing : ErrorCode::DigestMismatch;
          } else if (floor == Floor::Damaged) {
            expected = ErrorCode::DigestMismatch;
          }

          const StoreOpenOptions options =
              options_for(store, policy, writes ? StoreOpenMode::ReadWrite : StoreOpenMode::ReadOnly);
          if (expected.has_value()) {
            ++refused;
            CPE_REQUIRE_MSG(token_of(refusal(options)) == token_of(expected),
                            label + ": " + token_of(refusal(options)) + " instead of " + token_of(expected));
            CPE_REQUIRE_MSG(content_of(store) == before, label + ": a refused open changed the store");
            continue;
          }
          ++opened;
          {
            std::unique_ptr<ControlPlaneEpochAuthority> authority;
            try {
              authority = std::make_unique<ControlPlaneEpochAuthority>(options);
            } catch (const EpochError& error) {
              CPE_REQUIRE_MSG(false, label + ": " + error.what());
            }
            CPE_REQUIRE_MSG(authority->recovery().outcome() == outcome, label + ": " + authority->recovery().to_string());
            CPE_REQUIRE_MSG(authority->initialized() == initialized, label);
            if (!writes || (outcome == RecoveryOutcome::OpenedClean)) {
              CPE_REQUIRE_MSG(content_of(store) == before, label + ": a clean open changed the store");
            }
            if (initialized) {
              const bool adopted = outcome == RecoveryOutcome::AdoptedPreviousGeneration;
              CPE_REQUIRE_MSG(authority->status().epoch().value() == (adopted ? previous_epoch : files.epoch), label);
              CPE_REQUIRE_MSG(authority->status().durable_generation().value() ==
                                  (adopted ? previous_generation : files.generation),
                              label);
            }
            if (writes && !initialized) {
              std::uint64_t epoch = bounded ? bound.epoch : 0;
              std::uint64_t generation = bounded ? bound.generation : 0;
              if (live == State::Sound) {
                epoch = std::max(epoch, files.epoch);
                generation = std::max(generation, files.generation);
              }
              if (previous == State::Sound) {
                epoch = std::max(epoch, previous_epoch);
                generation = std::max(generation, previous_generation);
              }
              CPE_REQUIRE_MSG(initialize(*authority).has_value(), label);
              CPE_REQUIRE_MSG(authority->status().epoch().value() == epoch + 1, label);
              CPE_REQUIRE_MSG(authority->status().durable_generation().value() > generation,
                              label + ": the generation counter went backwards");
            }
          }
          if (writes) {
            CPE_REQUIRE_MSG(!refusal(options_for(store)).has_value(), label + ": not open after the repair");
          }
        }
      }
    }
  }
  CPE_REQUIRE_EQ(opened + refused, 180);
}

CPE_TEST(contract_recovery, a_lost_live_generation_is_refused_with_a_code_of_its_own) {
  const Files files = sound_files();
  for (const StoreOpenMode mode : {StoreOpenMode::ReadWrite, StoreOpenMode::ReadOnly}) {
    cpe_test::TempDirectory temporary;
    write_text(previous_of(temporary.path()), files.previous);
    write_text(floor_of(temporary.path()), files.floor);
    CPE_REQUIRE_EQ(token_of(refusal(options_for(temporary.path(), RecoveryPolicy::RefuseOnDamage, mode))),
                   token_of(ErrorCode::SnapshotMissing));
  }
}

CPE_TEST(contract_recovery, an_old_generation_stays_refused_after_the_domain_was_reinitialized) {
  // What an interrupted repair or a restored backup puts back lies below the new floor,
  // also when the store had lost its floor.
  const Files files = sound_files();
  cpe_test::TempDirectory temporary;
  write_text(live_of(temporary.path()), files.live);
  write_text(previous_of(temporary.path()), files.previous);
  {
    ControlPlaneEpochAuthority repaired(options_for(temporary.path(), RecoveryPolicy::ReinitializeDomain));
    CPE_REQUIRE(repaired.recovery().outcome() == RecoveryOutcome::ReinitializedDamagedStore);
    CPE_REQUIRE(!repaired.initialized());
  }
  write_text(live_of(temporary.path()), files.live);
  CPE_REQUIRE_EQ(token_of(refusal(options_for(temporary.path()))), token_of(ErrorCode::GenerationBelowFloor));
  fs::remove(live_of(temporary.path()));
  ControlPlaneEpochAuthority repaired(options_for(temporary.path()));
  CPE_REQUIRE(initialize(repaired).has_value());
  CPE_REQUIRE_EQ(repaired.current_epoch().value(), files.epoch + 1);
  CPE_REQUIRE(repaired.status().durable_generation().value() > files.generation);
}

CPE_TEST(contract_recovery, a_repair_with_a_file_beyond_the_bound_is_refused_as_a_whole) {
  const Files files = sound_files();
  cpe_test::TempDirectory temporary;
  write_text(live_of(temporary.path()), flipped(files.live));
  write_text(floor_of(temporary.path()), files.floor);
  const std::uint64_t size = std::uint64_t{max_snapshot_bytes} + detail::envelope_header_bytes + 1;
  {
    std::ofstream output(previous_of(temporary.path()), std::ios::binary);
    output.seekp(static_cast<std::streamoff>(size - 1));
    output.put('x');
  }
  CPE_REQUIRE_EQ(token_of(refusal(options_for(temporary.path(), RecoveryPolicy::ReinitializeDomain))),
                 token_of(ErrorCode::SizeLimitExceeded));
  CPE_REQUIRE_MSG(fs::exists(live_of(temporary.path())), "a refused repair removed the live file");
  CPE_REQUIRE(read_text(live_of(temporary.path())) == flipped(files.live));
  CPE_REQUIRE_EQ(fs::file_size(previous_of(temporary.path())), size);
  CPE_REQUIRE(!fs::exists(in(temporary.path(), StoreLayout::quarantine_directory)));
  // A floor larger than a floor can be is damage like any other.
  fs::remove(previous_of(temporary.path()));
  write_text(floor_of(temporary.path()), std::string(100000, 'x'));
  StoreOpenOptions options = options_for(temporary.path(), RecoveryPolicy::ReinitializeDomain);
  options.asserted_epoch_floor = 9;
  CPE_REQUIRE_EQ(token_of(refusal(options)), std::string("opened"));
  ControlPlaneEpochAuthority repaired(options_for(temporary.path()));
  CPE_REQUIRE(initialize(repaired).has_value());
  CPE_REQUIRE_EQ(repaired.current_epoch().value(), std::uint64_t{10});
}

CPE_TEST(contract_recovery, quarantined_copies_hold_the_bytes_they_are_named_after) {
  const Files files = sound_files();
  cpe_test::TempDirectory temporary;
  write_text(live_of(temporary.path()), flipped(files.live));
  write_text(previous_of(temporary.path()), files.previous);
  write_text(floor_of(temporary.path()), files.floor);
  ControlPlaneEpochAuthority repaired(options_for(temporary.path(), RecoveryPolicy::ReinitializeDomain));
  const std::vector<std::string> names = repaired.recovery().quarantined_files();
  const std::vector<std::string> bytes{flipped(files.live), files.previous, files.floor};
  CPE_REQUIRE_EQ(names.size(), bytes.size());
  for (std::size_t index = 0; index < names.size(); ++index) {
    CPE_REQUIRE_MSG(read_text(temporary.path() / names[index]) == bytes[index], names[index]);
    CPE_REQUIRE_MSG(names[index].find(sha256(std::string_view(bytes[index])).to_hex().substr(0, 16)) !=
                        std::string::npos,
                    names[index]);
  }
}

CPE_TEST(contract_recovery, an_assertion_that_names_no_epoch_is_no_assertion) {
  const Files files = sound_files();
  cpe_test::TempDirectory temporary;
  write_text(live_of(temporary.path()), flipped(files.live));
  const auto before = content_of(temporary.path());
  StoreOpenOptions options = options_for(temporary.path(), RecoveryPolicy::ReinitializeDomain);
  options.asserted_epoch_floor = 0;
  CPE_REQUIRE_EQ(token_of(refusal(options)), token_of(ErrorCode::AssertedEpochFloorRequired));
  CPE_REQUIRE(content_of(temporary.path()) == before);
}

CPE_TEST(contract_recovery, an_exhausted_instance_counter_is_refused_and_not_wrapped) {
  const Files files = sound_files();
  detail::FloorData bound = detail::decode_floor(envelope_of(files.floor).payload);
  bound.domain_instance = UINT64_MAX;
  cpe_test::TempDirectory temporary;
  write_text(floor_of(temporary.path()), floor_text(bound));
  ControlPlaneEpochAuthority authority(options_for(temporary.path()));
  CPE_REQUIRE_THROWS_CODE(initialize(authority), ErrorCode::CounterExhausted);
  CPE_REQUIRE(!authority.initialized());
}

#if defined(_WIN32)
CPE_TEST(contract_recovery, a_repair_that_cannot_write_its_floor_keeps_what_was_there) {
  const Files files = sound_files();
  cpe_test::TempDirectory temporary;
  write_text(live_of(temporary.path()), flipped(files.live));
  write_text(previous_of(temporary.path()), files.previous);
  write_text(floor_of(temporary.path()), files.floor);
  {
    const HeldFile held(floor_of(temporary.path()), FILE_SHARE_READ | FILE_SHARE_WRITE);
    CPE_REQUIRE_EQ(token_of(refusal(options_for(temporary.path(), RecoveryPolicy::ReinitializeDomain))),
                   token_of(ErrorCode::PublishFailed));
  }
  CPE_REQUIRE(read_text(live_of(temporary.path())) == flipped(files.live));
  CPE_REQUIRE(read_text(previous_of(temporary.path())) == files.previous);
  CPE_REQUIRE(read_text(floor_of(temporary.path())) == files.floor);
  CPE_REQUIRE_EQ(token_of(refusal(options_for(temporary.path()))), token_of(ErrorCode::DigestMismatch));
  CPE_REQUIRE_EQ(token_of(refusal(options_for(temporary.path(), RecoveryPolicy::ReinitializeDomain))),
                 std::string("opened"));
}

CPE_TEST(contract_recovery, a_file_that_is_only_held_open_is_not_repaired_away) {
  const Files files = sound_files();
  cpe_test::TempDirectory temporary;
  write_text(live_of(temporary.path()), flipped(files.live));
  write_text(previous_of(temporary.path()), files.previous);
  write_text(floor_of(temporary.path()), files.floor);
  {
    const HeldFile held(previous_of(temporary.path()), 0);
    CPE_REQUIRE_EQ(token_of(refusal(options_for(temporary.path(), RecoveryPolicy::ReinitializeDomain))),
                   token_of(ErrorCode::PermissionDenied));
  }
  CPE_REQUIRE(read_text(live_of(temporary.path())) == flipped(files.live));
  CPE_REQUIRE(!fs::exists(in(temporary.path(), StoreLayout::quarantine_directory)));
}
#endif
