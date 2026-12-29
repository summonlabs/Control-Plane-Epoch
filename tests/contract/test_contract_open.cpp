// Opening a store (README sections 2 and 4): which names belong to it, paths in any
// alphabet, readers beside a writer that initializes, and the writer lock.
#include "store_cases.hpp"

#include <atomic>
#include <thread>

using namespace store_cases;

CPE_TEST(contract_open, only_the_temporaries_of_an_interrupted_commit_are_retired) {
  cpe_test::TestAuthority fixture;
  fixture.close();
  const fs::path quarantine = in(fixture.store(), StoreLayout::quarantine_directory);
  fs::create_directories(quarantine);
  const std::vector<fs::path> foreign{
      fixture.store() / "authority.state.tmp.backup", fixture.store() / "authority.state.tmp.12",
      fixture.store() / "authority.state.tmp.12.x",   fixture.store() / "authority.state.tmp.12.7.old",
      fixture.store() / "authority.floor.tmp.",       fixture.store() / "other.state.tmp.12.7",
      quarantine / "notes.tmp.12.7"};
  const std::vector<fs::path> own{fixture.store() / "authority.state.tmp.12.7",
                                  fixture.store() / "authority.state.prev.tmp.4294967295.1",
                                  fixture.store() / "authority.floor.tmp.1.18446744073709551615"};
  for (const fs::path& path : foreign) {
    write_text(path, "kept");
  }
  for (const fs::path& path : own) {
    write_text(path, "interrupted");
  }
  fixture.reopen(StoreOpenMode::ReadOnly);
  for (const fs::path& path : own) {
    CPE_REQUIRE_MSG(fs::exists(path), "a reader removed " + path.filename().string());
  }
  fixture.reopen();
  for (const fs::path& path : foreign) {
    CPE_REQUIRE_MSG(fs::exists(path) && read_text(path) == "kept", "removed " + path.filename().string());
  }
  for (const fs::path& path : own) {
    CPE_REQUIRE_MSG(!fs::exists(path), "kept " + path.filename().string());
  }
}

CPE_TEST(contract_open, a_file_with_any_name_beside_the_store_is_ignored) {
  cpe_test::TestAuthority fixture;
  const std::string before = fixture.authority().status().to_string();
  fixture.close();
  const fs::path stranger = fixture.store() / fs::path(u8"\u65e5\u672c\u8a9e-\u0416.txt");
  write_text(stranger, "not ours");
  CPE_REQUIRE_EQ(token_of(refusal(options_for(fixture.store()))), std::string("opened"));
  fixture.reopen();
  CPE_REQUIRE_EQ(fixture.authority().status().to_string(), before);
  CPE_REQUIRE_EQ(read_text(stranger), std::string("not ours"));
}

CPE_TEST(contract_open, a_store_in_a_directory_with_any_name_works_and_is_named_in_refusals) {
  cpe_test::TempDirectory temporary;
  const fs::path directory = temporary.path() / fs::path(u8"\u8a2d\u65bd-\u0416-\u00e9");
  {
    ControlPlaneEpochAuthority authority(options_for(directory));
    CPE_REQUIRE(initialize(authority).has_value());
    CPE_REQUIRE_EQ(token_of(refusal(options_for(directory))), token_of(ErrorCode::StoreLocked));
  }
  CPE_REQUIRE(inspect_store(directory).verified());
  const fs::path absent = temporary.path() / fs::path(u8"\u7121\u3044");
  CPE_REQUIRE_EQ(token_of(refusal(options_for(absent, RecoveryPolicy::RefuseOnDamage, StoreOpenMode::ReadOnly))),
                 token_of(ErrorCode::StoreNotFound));
  CPE_REQUIRE_THROWS_CODE(inspect_store(absent), ErrorCode::StoreNotFound);
  CPE_REQUIRE(!fs::exists(absent));
  write_text(live_of(directory), flipped(read_text(live_of(directory))));
  try {
    ControlPlaneEpochAuthority authority(options_for(directory));
    CPE_REQUIRE(false);
  } catch (const EpochError& error) {
    CPE_REQUIRE_EQ(token_of(error.code()), token_of(ErrorCode::DigestMismatch));
    CPE_REQUIRE_MSG(error.explanation().detail().find("\xE8\xA8\xAD\xE6\x96\xBD-\xD0\x96-\xC3\xA9") != std::string::npos,
                    error.explanation().detail());
  }
}

CPE_TEST(contract_open, a_reader_beside_an_initialization_sees_no_domain_or_all_of_it) {
  constexpr int kStores = 60;
  cpe_test::TempDirectory temporary;
  std::vector<fs::path> stores;
  for (int index = 0; index < kStores; ++index) {
    stores.push_back(temporary.path() / ("store-" + std::to_string(index)));
    fs::create_directories(stores.back());
  }
  std::atomic<int> current{0};
  std::atomic<bool> ended{false};
  std::vector<std::string> odd(2);
  std::vector<std::thread> readers;
  for (std::size_t reader = 0; reader < odd.size(); ++reader) {
    readers.emplace_back([&, reader] {
      while (!ended.load() && odd[reader].empty()) {
        const fs::path& store = stores[static_cast<std::size_t>(current.load())];
        try {
          ControlPlaneEpochAuthority view(options_for(store, RecoveryPolicy::RefuseOnDamage, StoreOpenMode::ReadOnly));
          if (view.initialized() && (view.current_epoch().value() != 1 || !view.recovery().floor_digest().has_value())) {
            odd[reader] = view.recovery().to_string();
          }
        } catch (const std::exception& error) {
          odd[reader] = error.what();
        }
      }
    });
  }
  std::string failed;
  for (int index = 0; index < kStores && failed.empty(); ++index) {
    current.store(index);
    try {
      ControlPlaneEpochAuthority authority(options_for(stores[static_cast<std::size_t>(index)]));
      const Status initialized = initialize(authority);
      failed = initialized.has_value() ? "" : initialized.rejection().to_string();
    } catch (const std::exception& error) {
      failed = error.what();
    }
  }
  ended.store(true);
  for (std::thread& reader : readers) {
    reader.join();
  }
  CPE_REQUIRE_EQ(failed, std::string());
  CPE_REQUIRE_EQ(odd[0], std::string());
  CPE_REQUIRE_EQ(odd[1], std::string());
}

CPE_TEST(contract_open, a_reader_beside_a_busy_writer_always_finds_the_store_whole) {
#if defined(__SANITIZE_ADDRESS__) || !defined(NDEBUG)
  constexpr int kCommits = 60;
#else
  constexpr int kCommits = 200;
#endif
  cpe_test::TestAuthority fixture;
  (void)fixture.register_controller("ctrl-0");
  std::atomic<bool> ended{false};
  std::atomic<bool> backwards{false};
  std::vector<std::string> odd(4);
  std::vector<std::thread> readers;
  for (std::size_t reader = 0; reader < odd.size(); ++reader) {
    readers.emplace_back([&, reader] {
      std::uint64_t last = 0;
      while (!ended.load() && odd[reader].empty()) {
        try {
          std::uint64_t generation = 0;
          if (reader % 2 == 0) {
            const StoreInspection inspection = inspect_store(fixture.store());
            if (!inspection.read_only_safe()) {
              odd[reader] = inspection.to_string();
              break;
            }
            generation = inspection.durable_generation()->value();
          } else {
            ControlPlaneEpochAuthority view(
                options_for(fixture.store(), RecoveryPolicy::RefuseOnDamage, StoreOpenMode::ReadOnly));
            generation = view.status().durable_generation().value();
          }
          if (generation < last) {
            backwards.store(true);
          }
          last = generation;
        } catch (const std::exception& error) {
          odd[reader] = error.what();
        }
      }
    });
  }
  int committed = 0;
  bool refused = false;
  for (int index = 0; index < kCommits; ++index) {
    try {
      committed += fixture.authority().register_controller(registration("ctrl-" + std::to_string(index % 8))).has_value()
                       ? 1
                       : 0;
    } catch (const EpochError&) {
      // Readers can keep Windows from replacing a file; that command is refused,
      // and what it had published is taken back.
      refused = true;
    }
  }
  ended.store(true);
  for (std::thread& reader : readers) {
    reader.join();
  }
  for (const std::string& text : odd) {
    CPE_REQUIRE_EQ(text, std::string());
  }
  CPE_REQUIRE(committed > 0);
  CPE_REQUIRE_MSG(refused || !backwards.load(), "a reader saw an older generation after a newer one");
  CPE_REQUIRE(inspect_store(fixture.store()).read_only_safe());
}

CPE_TEST(contract_open, one_writer_holds_the_store_and_readers_change_nothing) {
  cpe_test::TestAuthority fixture;
  const auto before = content_of(fixture.store());
  CPE_REQUIRE_EQ(token_of(refusal(options_for(fixture.store()))), token_of(ErrorCode::StoreLocked));
  for (const RecoveryPolicy policy : {RecoveryPolicy::RefuseOnDamage, RecoveryPolicy::AdoptPreviousGeneration,
                                      RecoveryPolicy::ReinitializeDomain}) {
    CPE_REQUIRE_EQ(token_of(refusal(options_for(fixture.store(), policy, StoreOpenMode::ReadOnly))),
                   std::string("opened"));
  }
  CPE_REQUIRE(inspect_store(fixture.store()).read_only_safe());
  CPE_REQUIRE(content_of(fixture.store()) == before);
  fixture.close();
  CPE_REQUIRE_EQ(token_of(refusal(options_for(fixture.store()))), std::string("opened"));
  CPE_REQUIRE(content_of(fixture.store()) == before);
}

CPE_TEST(contract_open, unusable_options_and_places_are_refused_before_anything_is_made) {
  cpe_test::TempDirectory temporary;
  StoreOpenOptions options = options_for(temporary.path() / "made");
  options.max_snapshot_bytes = 0;
  CPE_REQUIRE_EQ(token_of(refusal(options)), token_of(ErrorCode::InvalidOption));
  options.max_snapshot_bytes = max_snapshot_bytes + 1;
  CPE_REQUIRE_EQ(token_of(refusal(options)), token_of(ErrorCode::InvalidOption));
  CPE_REQUIRE(!fs::exists(temporary.path() / "made"));
  CPE_REQUIRE_EQ(token_of(refusal(options_for(fs::path()))), token_of(ErrorCode::PathInvalid));
  write_text(temporary.path() / "file", "x");
  CPE_REQUIRE_EQ(token_of(refusal(options_for(temporary.path() / "file"))), token_of(ErrorCode::PathInvalid));
  CPE_REQUIRE_EQ(token_of(refusal(options_for(temporary.path() / "file" / "below"))),
                 token_of(ErrorCode::PathInvalid));
}
