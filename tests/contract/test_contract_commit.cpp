// The commit protocol (README section 4): a refused commit is nowhere, an interrupted
// one is the old state or the whole new one, and nothing unreadable is published.
#include "store_cases.hpp"

using namespace store_cases;
using detail::DurableFaultPoint;

namespace {

constexpr DurableFaultPoint kPoints[] = {DurableFaultPoint::AfterTempWrite, DurableFaultPoint::AfterTempVerify,
                                         DurableFaultPoint::AfterRetainPrevious, DurableFaultPoint::AfterPublish,
                                         DurableFaultPoint::AfterFloorWrite};

/// What of the status is durable; the rest says how the store was opened.
[[maybe_unused]] std::string durable_state(const ControlPlaneEpochAuthority& authority) {
  const AuthorityStatus status = authority.status();
  return "epoch " + status.epoch().to_string() + " generation " + status.durable_generation().to_string() +
         " controllers " + std::to_string(status.controller_count()) + " digest " + status.snapshot_digest().to_hex();
}

}  // namespace

CPE_TEST(contract_commit, an_interrupted_initialization_leaves_a_store_that_opens) {
  for (const DurableFaultPoint point : kPoints) {
    const std::string label(detail::durable_fault_point_token(point));
    cpe_test::TempDirectory temporary;
    {
      ControlPlaneEpochAuthority authority(options_for(temporary.path()));
      detail::arm_durable_fault(point);
      CPE_REQUIRE_THROWS_CODE(initialize(authority), ErrorCode::CommitFailed);
      detail::clear_durable_fault();
      CPE_REQUIRE_MSG(!authority.initialized(), label);
    }
    CPE_REQUIRE_MSG(!refusal(options_for(temporary.path())).has_value(),
                    label + ": " + token_of(refusal(options_for(temporary.path()))));
    ControlPlaneEpochAuthority authority(options_for(temporary.path()));
    if (!authority.initialized()) {
      CPE_REQUIRE_MSG(initialize(authority).has_value(), label);
      CPE_REQUIRE_MSG(authority.current_epoch().value() == 1, label + ": a refused initialization used up an epoch");
    }
    CPE_REQUIRE_MSG(authority.register_controller(registration("ctrl-a")).has_value(), label);
    CPE_REQUIRE_MSG(inspect_store(temporary.path()).read_only_safe(), label);
  }
}

CPE_TEST(contract_commit, an_initialization_whose_floor_cannot_be_written_is_undone) {
  cpe_test::TempDirectory temporary;
  {
    ControlPlaneEpochAuthority authority(options_for(temporary.path()));
    fs::create_directory(floor_of(temporary.path()));
    bool refused = false;
    try {
      refused = !initialize(authority).has_value();
    } catch (const EpochError&) {
      refused = true;
    }
    CPE_REQUIRE(refused);
    CPE_REQUIRE(!authority.initialized());
    fs::remove(floor_of(temporary.path()));
    CPE_REQUIRE_MSG(content_of(temporary.path()).empty(), "a refused initialization left files behind");
  }
  ControlPlaneEpochAuthority authority(options_for(temporary.path()));
  CPE_REQUIRE(!authority.initialized());
  CPE_REQUIRE(initialize(authority).has_value());
  CPE_REQUIRE_EQ(authority.current_epoch().value(), std::uint64_t{1});
}

#if defined(_WIN32)
CPE_TEST(contract_commit, a_commit_whose_floor_cannot_be_published_is_not_what_a_restart_finds) {
  cpe_test::TestAuthority fixture;
  (void)fixture.register_controller("ctrl-a");
  const std::string before = durable_state(fixture.authority());
  {
    const HeldFile held(floor_of(fixture.store()), FILE_SHARE_READ | FILE_SHARE_WRITE);
    CPE_REQUIRE_THROWS_CODE(fixture.authority().register_controller(registration("ctrl-b")), ErrorCode::PublishFailed);
  }
  CPE_REQUIRE_EQ(durable_state(fixture.authority()), before);
  {
    ControlPlaneEpochAuthority view(
        options_for(fixture.store(), RecoveryPolicy::RefuseOnDamage, StoreOpenMode::ReadOnly));
    CPE_REQUIRE_EQ(durable_state(view), before);
  }
  fixture.reopen();
  CPE_REQUIRE_EQ(durable_state(fixture.authority()), before);
  CPE_REQUIRE(!fixture.authority().controller_record(cpe_test::controller_id("ctrl-b")).has_value());
  const std::uint64_t generation = fixture.authority().status().durable_generation().value();
  (void)fixture.register_controller("ctrl-b");
  CPE_REQUIRE_EQ(fixture.authority().status().durable_generation().value(), generation + 1);
  CPE_REQUIRE(inspect_store(fixture.store()).read_only_safe());
}

CPE_TEST(contract_commit, a_commit_whose_generation_cannot_be_published_changes_nothing) {
  cpe_test::TestAuthority fixture;
  (void)fixture.register_controller("ctrl-a");
  const std::string before = durable_state(fixture.authority());
  for (const fs::path& blocked : {live_of(fixture.store()), previous_of(fixture.store())}) {
    const std::string live = read_text(live_of(fixture.store()));
    {
      const HeldFile held(blocked, FILE_SHARE_READ | FILE_SHARE_WRITE);
      CPE_REQUIRE_THROWS_CODE(fixture.authority().register_controller(registration("ctrl-b")),
                              ErrorCode::PublishFailed);
    }
    CPE_REQUIRE_EQ(durable_state(fixture.authority()), before);
    CPE_REQUIRE(read_text(live_of(fixture.store())) == live);
  }
  fixture.reopen();
  CPE_REQUIRE_EQ(durable_state(fixture.authority()), before);
}
#endif

CPE_TEST(contract_commit, a_generation_the_next_open_would_refuse_is_never_published) {
  cpe_test::TestAuthority fixture;
  (void)fixture.register_controller("ctrl-a");
  fixture.close();
  const auto files = content_of(fixture.store());
  const auto damage = std::vector<void (*)(detail::AuthorityImage&)>{
      [](detail::AuthorityImage& image) { image.domain_instance = 0; },
      [](detail::AuthorityImage& image) { image.next_grant_id = 0; },
      [](detail::AuthorityImage& image) { image.controllers.front().registration_count = 0; },
      [](detail::AuthorityImage& image) { std::swap(image.controllers.front(), image.controllers.back()); },
      [](detail::AuthorityImage& image) { image.transition_count += 1; }};
  for (std::size_t index = 0; index < damage.size(); ++index) {
    const std::unique_ptr<detail::AuthorityStore> store = detail::AuthorityStore::open(options_for(fixture.store()));
    detail::AuthorityImage image = store->image();
    damage[index](image);
    bool refused = false;
    try {
      (void)store->commit(image);
    } catch (const EpochError&) {
      refused = true;
    }
    CPE_REQUIRE_MSG(refused, "published state " + std::to_string(index));
    CPE_REQUIRE_MSG(content_of(fixture.store()) == files, "state " + std::to_string(index) + " changed the store");
  }
  CPE_REQUIRE_EQ(token_of(refusal(options_for(fixture.store()))), std::string("opened"));
}

CPE_TEST(contract_commit, every_commit_leaves_the_files_the_readme_describes) {
  cpe_test::TestAuthority fixture;
  for (int round = 0; round < 6; ++round) {
    const std::string superseded = read_text(live_of(fixture.store()));
    (void)fixture.register_controller("ctrl-" + std::to_string(round));
    const std::optional<DurableCommitReport> report = fixture.authority().last_commit();
    CPE_REQUIRE(report.has_value());
    const std::string live = read_text(live_of(fixture.store()));
    CPE_REQUIRE(read_text(previous_of(fixture.store())) == superseded);
    CPE_REQUIRE_EQ(envelope_of(live).generation, report->generation().value());
    CPE_REQUIRE_EQ(envelope_of(live).epoch, report->epoch().value());
    CPE_REQUIRE_EQ(live.size(), static_cast<std::size_t>(report->bytes_written()));
    CPE_REQUIRE(report->retained_previous_generation());
    const detail::FloorData floor = detail::decode_floor(envelope_of(read_text(floor_of(fixture.store()))).payload);
    CPE_REQUIRE_EQ(floor.generation, report->generation().value());
    CPE_REQUIRE_EQ(floor.epoch, report->epoch().value());
    CPE_REQUIRE_EQ(floor.snapshot_digest, report->snapshot_digest());
    CPE_REQUIRE_EQ(content_of(fixture.store()).size(), std::size_t{3});
  }
}
