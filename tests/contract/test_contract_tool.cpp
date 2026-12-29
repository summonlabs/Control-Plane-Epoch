// Control Plane Epoch 1.0.0 - Summon Software Labs
// The three programs as README section 7 describes them: options, exit codes,
// output lines, and what a refused command line leaves behind.
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "test_harness.hpp"
#include "test_support.hpp"

#if defined(_WIN32)
// The start code of MinGW would expand * and ? in arguments.
extern "C" {
extern int _dowildcard;
int _dowildcard = 0;
}
#endif

namespace {

using namespace dccp::epoch;
using cpe_test::ChildProcess;
using cpe_test::TempDirectory;
using cpe_test::TestAuthority;

constexpr const char* kScopes = "authority.grant,authority.revoke,epoch.advance,facility.state";

[[nodiscard]] std::string utf8(const std::filesystem::path& path) {
  const std::u8string text = path.u8string();
  return std::string(reinterpret_cast<const char*>(text.data()), text.size());
}

[[nodiscard]] std::filesystem::path below(const std::filesystem::path& directory, std::u8string_view name) {
  return directory / std::filesystem::path(name);
}

struct Outcome {
  int code = 0;
  std::string text;
};

[[nodiscard]] Outcome run(const char* program, const std::vector<std::string>& arguments) {
  ChildProcess child(program, arguments);
  Outcome outcome;
  for (const std::string& line : child.read_all_lines()) {
    outcome.text += line + '\n';
  }
  outcome.code = child.wait();
  return outcome;
}

[[nodiscard]] Outcome cli(const std::vector<std::string>& arguments) {
  return run(CONTROL_PLANE_EPOCH_CLI_EXE, arguments);
}

/// Starts an authority that has to refuse its command line. One that serves
/// instead is ended and reported with code -1.
[[nodiscard]] Outcome authority(const std::vector<std::string>& arguments) {
  ChildProcess child(CONTROL_PLANE_EPOCH_AUTHORITY_EXE, arguments);
  Outcome outcome;
  while (true) {
    const std::optional<std::string> line = child.read_line();
    if (!line.has_value()) {
      outcome.code = child.wait();
      return outcome;
    }
    outcome.text += *line + '\n';
    if (line->rfind("authority-ready ", 0) == 0) {
      child.terminate();
      (void)child.wait();
      outcome.code = -1;
      return outcome;
    }
  }
}

[[nodiscard]] bool contains(const Outcome& outcome, const std::string& text) {
  return outcome.text.find(text) != std::string::npos;
}

[[nodiscard]] std::string read_bytes(const std::filesystem::path& path) {
  std::ifstream stream(path, std::ios::binary);
  std::ostringstream bytes;
  bytes << stream.rdbuf();
  return bytes.str();
}

void write_bytes(const std::filesystem::path& path, const std::string& text) {
  std::ofstream stream(path, std::ios::binary | std::ios::trunc);
  stream << text;
}

void require_code(const Outcome& outcome, int code) {
  CPE_REQUIRE_MSG(outcome.code == code, "exit code " + std::to_string(outcome.code) + " instead of " +
                                            std::to_string(code) + ":\n" + outcome.text.substr(0, 600));
}

/// The token of the first grant of a one-shot command.
[[nodiscard]] std::string token_of(const Outcome& outcome) {
  const std::size_t start = outcome.text.find("\ntoken ");
  CPE_REQUIRE_MSG(start != std::string::npos, outcome.text);
  const std::size_t end = outcome.text.find('\n', start + 1);
  return outcome.text.substr(start + 7, end - start - 7);
}

}  // namespace

CPE_TEST(contract_tool, an_unknown_option_is_a_usage_error) {
  TestAuthority store;
  store.close();
  const std::string path = utf8(store.store());
  require_code(cli({"status", "--store", path, "--bogus"}), 2);
  require_code(cli({"status", "--store", path, "--bogus=1"}), 2);
  require_code(cli({"inspect-token", "--tokn", "x", "--token", "y"}), 2);
  require_code(authority({"--store", path, "--readonly"}), 2);
  require_code(authority({"--store", path, "--max-request", "5"}), 2);
  require_code(run(CONTROL_PLANE_EPOCH_CONTROLLER_EXE, {"--endpoint", "127.0.0.1:1", "--controller", "c", "--action",
                                                        "status", "--bogus", "1"}),
               2);
}

CPE_TEST(contract_tool, an_option_of_another_command_is_a_usage_error) {
  TestAuthority store;
  store.close();
  const std::string path = utf8(store.store());
  require_code(cli({"status", "--store", path, "--expected-epoch", "7"}), 2);
  require_code(cli({"verify", "--store", path, "--recovery-policy", "reinitialize-domain"}), 2);
  require_code(cli({"register", "--store", path, "--controller", "c", "--class", "observation"}), 2);
  require_code(authority({"--store", path, "--domain", "facility-beta"}), 2);
}

CPE_TEST(contract_tool, a_word_too_many_is_a_usage_error) {
  TestAuthority store;
  store.close();
  const std::string path = utf8(store.store());
  require_code(cli({"status", "extra", "--store", path}), 2);
  require_code(authority({"--store", path, "extra"}), 2);
  require_code(authority({"--store", path, "--read-only", "no"}), 2);
  require_code(authority({"--store", path, "--read-only=no"}), 2);
}

CPE_TEST(contract_tool, a_missing_value_is_a_usage_error) {
  // The store is a plain file, so that a program which accepts the line cannot
  // come as far as listening on every address of the machine.
  TempDirectory directory;
  const std::filesystem::path file = directory.file("plain");
  write_bytes(file, "not a directory");
  require_code(authority({"--store", utf8(file), "--bind"}), 2);
  require_code(authority({"--store", utf8(file), "--bind="}), 2);
  require_code(authority({"--store", utf8(file), "--port-file", "--port", "0"}), 2);
  require_code(authority({"--store"}), 2);
}

CPE_TEST(contract_tool, a_number_is_read_whole_or_refused) {
  TestAuthority store;
  store.close();
  const std::string path = utf8(store.store());
  for (const std::string text : {"+5", "-5", " 5", "5 ", "5x", "0x5", "05", "", "5.0", "18446744073709551616"}) {
    require_code(cli({"history", "--store", path, "--limit=" + text}), 2);
  }
  require_code(cli({"history", "--store", path, "--limit", "5"}), 0);
  TempDirectory directory;
  const std::filesystem::path file = directory.file("plain");
  write_bytes(file, "not a directory");
  require_code(authority({"--store", utf8(file), "--workers", "4294967297"}), 2);
  require_code(authority({"--store", utf8(file), "--port", "65536"}), 2);
  require_code(authority({"--store", utf8(file), "--queue-depth", "0"}), 2);
  require_code(authority({"--store", utf8(file), "--max-connections", "129"}), 2);
}

CPE_TEST(contract_tool, help_is_a_completed_command) {
  for (const char* program :
       {CONTROL_PLANE_EPOCH_CLI_EXE, CONTROL_PLANE_EPOCH_AUTHORITY_EXE, CONTROL_PLANE_EPOCH_CONTROLLER_EXE}) {
    const Outcome help = run(program, {"--help"});
    require_code(help, 0);
    CPE_REQUIRE_MSG(contains(help, "usage: control-plane-epoch-"), help.text);
    require_code(run(program, {}), 2);
  }
}

CPE_TEST(contract_tool, a_wrong_authority_command_line_leaves_nothing_behind) {
  TempDirectory directory;
  const std::filesystem::path store = directory.file("store");
  const std::vector<std::string> line{"--store", utf8(store), "--init",   "--domain", "facility-alpha",
                                      "--root",  "root",      "--scopes", kScopes};
  const std::vector<std::vector<std::string>> wrong{
      {"--max-requests", "many"}, {"--port", "70000"}, {"--workers", "0"}, {"--max-connections", "0"}};
  for (const std::vector<std::string>& addition : wrong) {
    std::vector<std::string> arguments = line;
    arguments.insert(arguments.end(), addition.begin(), addition.end());
    require_code(authority(arguments), 2);
    CPE_REQUIRE_MSG(!std::filesystem::exists(store), addition.front());
  }
  require_code(authority({"--store", utf8(store), "--init", "--domain", "facility-alpha"}), 2);
  CPE_REQUIRE(!std::filesystem::exists(store));
}

CPE_TEST(contract_tool, an_unknown_command_leaves_nothing_behind) {
  TempDirectory directory;
  const std::filesystem::path store = directory.file("store");
  require_code(cli({"frobnicate", "--store", utf8(store)}), 2);
  CPE_REQUIRE(!std::filesystem::exists(store));
}

CPE_TEST(contract_tool, a_wrong_store_path_stays_what_it_is) {
  TestAuthority source;
  const std::string token = source.root_authority().to_string();
  source.close();
  TempDirectory directory;
  const std::filesystem::path missing = directory.file("missing");
  const std::filesystem::path empty = directory.file("empty");
  std::filesystem::create_directory(empty);
  const std::vector<std::vector<std::string>> commands{
      {"register", "--controller", "c"},
      {"root-authority"},
      {"advance", "--expected-epoch", "1", "--sponsor", token},
      {"revoke", "--target", "controller", "--controller", "c", "--sponsor", token},
      {"validate", "--token", token, "--scope", "facility.state"},
      {"status"},
      {"recovery"}};
  for (const std::vector<std::string>& command : commands) {
    std::vector<std::string> arguments = command;
    arguments.push_back("--store");
    arguments.push_back(utf8(missing));
    const Outcome absent = cli(arguments);
    require_code(absent, 1);
    CPE_REQUIRE_MSG(contains(absent, "failure code=persistence.store_not_found "), absent.text);
    CPE_REQUIRE_MSG(!std::filesystem::exists(missing), command.front());

    arguments.back() = utf8(empty);
    (void)cli(arguments);
    CPE_REQUIRE_MSG(std::filesystem::is_empty(empty), command.front());
  }
  for (const std::string policy : {"adopt-previous-generation", "reinitialize-domain"}) {
    for (const std::filesystem::path& path : {missing, empty}) {
      const Outcome repair = cli({"recovery", "--store", utf8(path), "--recovery-policy", policy});
      require_code(repair, 1);
      CPE_REQUIRE_MSG(policy != "reinitialize-domain" ||
                          contains(repair, "failure code=persistence.asserted_epoch_floor_required "),
                      repair.text);
    }
    CPE_REQUIRE_MSG(!std::filesystem::exists(missing) && std::filesystem::is_empty(empty), policy);
  }
}

CPE_TEST(contract_tool, a_refused_initialization_leaves_nothing_behind) {
  TempDirectory directory;
  const std::filesystem::path store = directory.file("store");
  const Outcome refused =
      cli({"init", "--store", utf8(store), "--domain", "no spaces", "--root", "root", "--scopes", kScopes});
  require_code(refused, 3);
  CPE_REQUIRE_MSG(contains(refused, "rejected code=identity.invalid_syntax retryable=false detail="), refused.text);
  CPE_REQUIRE(!std::filesystem::exists(store));
  require_code(cli({"init", "--store", utf8(store), "--domain", "alpha", "--root", "root"}), 2);
  CPE_REQUIRE(!std::filesystem::exists(store));
}

CPE_TEST(contract_tool, a_note_reaches_the_ledger_in_every_script) {
  TempDirectory directory;
  const std::filesystem::path store = directory.file("store");
  const std::u8string text = u8"Pr\u00FCfung \u691C\u67FB \u0437\u0430\u043B";
  const std::string note(reinterpret_cast<const char*>(text.data()), text.size());
  const Outcome initialized = cli({"init", "--store", utf8(store), "--domain", "alpha", "--root", "root", "--scopes",
                                   kScopes, "--note", note});
  require_code(initialized, 0);

  StoreOpenOptions options;
  options.directory = store;
  options.mode = StoreOpenMode::ReadOnly;
  const ControlPlaneEpochAuthority reader(options);
  const Result<EpochHistoryPage> page = reader.history(HistoryQuery{});
  CPE_REQUIRE(page.has_value());
  CPE_REQUIRE_EQ(page.value().records().front().provenance().note(), note);
}

CPE_TEST(contract_tool, a_store_path_may_hold_letters_of_every_script) {
  TempDirectory directory;
  const std::filesystem::path store = below(directory.path(), u8"\u0437\u0430\u043B \u691C\u67FB \u00FC");
  const std::filesystem::path copy = store / "copy.cpesnap";
  require_code(
      cli({"init", "--store", utf8(store), "--domain", "alpha", "--root", "root", "--scopes", kScopes}), 0);
  CPE_REQUIRE(std::filesystem::exists(store / std::string(StoreLayout::snapshot_file)));
  require_code(cli({"verify", "--store", utf8(store)}), 0);
  const Outcome snapshot = cli({"snapshot", "--store", utf8(store), "--out", utf8(copy)});
  require_code(snapshot, 0);
  CPE_REQUIRE_EQ(read_bytes(copy), read_bytes(store / std::string(StoreLayout::snapshot_file)));

  const std::filesystem::path token = below(directory.path(), u8"\u0437\u0430\u043B.token");
  const Outcome root = cli({"root-authority", "--store", utf8(store)});
  require_code(root, 0);
  write_bytes(token, token_of(root) + "\r\n");
  require_code(cli({"inspect-token", "--token-file", utf8(token)}), 0);
}

CPE_TEST(contract_tool, a_snapshot_name_may_hold_letters_of_every_script) {
  TestAuthority store;
  store.close();
  const std::filesystem::path copy = below(store.store(), u8"\u691C\u67FB.cpesnap");
  require_code(cli({"snapshot", "--store", utf8(store.store()), "--out", utf8(copy)}), 0);
  CPE_REQUIRE_EQ(read_bytes(copy), read_bytes(store.file(std::string(StoreLayout::snapshot_file))));
}

CPE_TEST(contract_tool, arguments_keep_their_quotes_and_backslashes) {
  for (const std::string word : {"a \"quoted\" word", "ends with \\", "both \\\" of them", "*"}) {
    const Outcome outcome = cli({word});
    require_code(outcome, 2);
    CPE_REQUIRE_MSG(contains(outcome, "unknown command '" + word + "'"), outcome.text);
  }
}

CPE_TEST(contract_tool, a_snapshot_never_replaces_a_file_of_its_store) {
  TestAuthority store;
  (void)store.register_controller("worker");
  store.close();
  for (const std::string_view name :
       {StoreLayout::snapshot_file, StoreLayout::previous_snapshot_file, StoreLayout::floor_file,
        StoreLayout::lock_file, StoreLayout::quarantine_directory}) {
    const std::filesystem::path target = store.file(std::string(name));
    const bool present = std::filesystem::exists(target);
    const std::string before = present ? read_bytes(target) : std::string();
    const Outcome outcome = cli({"snapshot", "--store", utf8(store.store()), "--out", utf8(target)});
    CPE_REQUIRE_MSG(outcome.code != 0, std::string(name) + ": " + outcome.text);
    CPE_REQUIRE_EQ(std::filesystem::exists(target), present);
    CPE_REQUIRE_MSG(!present || read_bytes(target) == before, std::string(name));
  }
  require_code(cli({"verify", "--store", utf8(store.store())}), 0);
}

CPE_TEST(contract_tool, a_snapshot_replaces_an_older_copy_and_leaves_no_rest) {
  TestAuthority store;
  store.close();
  TempDirectory directory;
  const std::filesystem::path copy = directory.file("copy.cpesnap");
  write_bytes(copy, "older");
  const Outcome written = cli({"snapshot", "--store", utf8(store.store()), "--out", utf8(copy)});
  require_code(written, 0);
  CPE_REQUIRE_MSG(contains(written, "snapshot written=" + utf8(copy) + "\n"), written.text);
  CPE_REQUIRE_EQ(read_bytes(copy), read_bytes(store.file(std::string(StoreLayout::snapshot_file))));
  const Outcome refused =
      cli({"snapshot", "--store", utf8(store.store()), "--out", utf8(directory.file("missing") / "copy")});
  require_code(refused, 1);
  CPE_REQUIRE_MSG(contains(refused, "failure code="), refused.text);
  CPE_REQUIRE_EQ(std::distance(std::filesystem::directory_iterator(directory.path()),
                               std::filesystem::directory_iterator()),
                 std::ptrdiff_t{1});
}

CPE_TEST(contract_tool, validate_never_guesses_the_authority_class) {
  TestAuthority store;
  const std::string token = store.root_authority().to_string();
  store.close();
  const std::string path = utf8(store.store());
  const auto validate = [&path, &token](const std::string& name) {
    return cli({"validate", "--store", path, "--token", token, "--scope", "epoch.advance", "--class", name});
  };
  require_code(validate("mutation"), 0);
  const Outcome typing_error = validate("observaton");
  require_code(typing_error, 3);
  CPE_REQUIRE_MSG(contains(typing_error, "rejected code="), typing_error.text);
}

CPE_TEST(contract_tool, inspect_token_reads_tokens_of_both_classes) {
  TestAuthority store;
  const MutationAuthority root = store.root_authority();
  const ControllerRegistration worker = store.register_controller("worker");
  const AuthorityGrantView view = store.acquire("worker", worker.incarnation_id(), {"facility.inventory"}, root,
                                                AuthorityClass::Observation);
  CPE_REQUIRE(view.observation_authority().has_value());
  const Outcome mutation = cli({"inspect-token", "--token", root.to_string()});
  require_code(mutation, 0);
  CPE_REQUIRE_MSG(contains(mutation, " class=mutation epoch=1 "), mutation.text);
  const Outcome observation = cli({"inspect-token", "--token", view.observation_authority()->to_string()});
  require_code(observation, 0);
  CPE_REQUIRE_MSG(contains(observation, " class=observation epoch=1 controller=worker "), observation.text);
}

CPE_TEST(contract_tool, two_sources_of_one_token_are_a_usage_error) {
  TestAuthority store;
  const std::string token = store.root_authority().to_string();
  store.close();
  const std::filesystem::path file = store.file("sponsor.token");
  write_bytes(file, token + "\n");
  const std::string path = utf8(store.store());
  require_code(cli({"inspect-token", "--token", token, "--token-file", utf8(file)}), 2);
  require_code(cli({"advance", "--store", path, "--expected-epoch", "1", "--sponsor", token, "--sponsor-file",
                    utf8(file)}),
               2);
  require_code(cli({"verify", "--store", path}), 0);
  const Outcome status = cli({"status", "--store", path});
  CPE_REQUIRE_MSG(contains(status, " epoch=1 "), status.text);
}

CPE_TEST(contract_tool, revoke_never_ignores_the_grant_it_was_given) {
  TestAuthority store;
  const std::string root = store.root_authority().to_string();
  (void)store.register_controller("worker");
  store.close();
  const std::string path = utf8(store.store());
  require_code(cli({"revoke", "--store", path, "--target", "controller", "--controller", "worker", "--grant", "2",
                    "--sponsor", root}),
               2);
  require_code(cli({"revoke", "--store", path, "--target", "grant", "--controller", "worker", "--grant", "2",
                    "--through", "1", "--sponsor", root}),
               2);
  const Outcome status = cli({"status", "--store", path});
  CPE_REQUIRE_MSG(contains(status, " revocations=0 "), status.text);
}

CPE_TEST(contract_tool, token_files_are_one_token_with_or_without_a_line_end) {
  TestAuthority store;
  const std::string token = store.root_authority().to_string();
  store.close();
  const std::filesystem::path file = store.file("root.token");
  for (const std::string end : {"", "\n", "\r\n"}) {
    write_bytes(file, token + end);
    require_code(cli({"inspect-token", "--token-file", utf8(file)}), 0);
  }
  write_bytes(file, token + "\n" + token + "\n");
  require_code(cli({"inspect-token", "--token-file", utf8(file)}), 3);
  write_bytes(file, "");
  require_code(cli({"inspect-token", "--token-file", utf8(file)}), 2);
  write_bytes(file, std::string((64u * 1024u) + 1u, 'x'));
  require_code(cli({"inspect-token", "--token-file", utf8(file)}), 2);
  require_code(cli({"inspect-token", "--token-file", utf8(store.file("absent.token"))}), 2);
}

CPE_TEST(contract_tool, output_nobody_receives_is_no_success) {
  TestAuthority store;
  store.close();
  for (const std::vector<std::string>& arguments :
       {std::vector<std::string>{"status", "--store", utf8(store.store())}, std::vector<std::string>{"--help"}}) {
    ChildProcess child(CONTROL_PLANE_EPOCH_CLI_EXE, arguments, false);
    const int code = child.wait();
#if defined(_WIN32)
    CPE_REQUIRE_EQ(code, 1);
#else
    CPE_REQUIRE(code != 0);
#endif
  }
}

CPE_TEST(contract_tool, exit_codes_tell_a_rejection_from_a_failure) {
  TestAuthority store;
  const std::string root = store.root_authority().to_string();
  store.close();
  const std::string path = utf8(store.store());
  const Outcome conflict = cli({"advance", "--store", path, "--expected-epoch", "9", "--sponsor", root});
  require_code(conflict, 3);
  CPE_REQUIRE_MSG(contains(conflict, "rejected code=epoch.conflict retryable=true detail="), conflict.text);
  const Outcome zero = cli({"advance", "--store", path, "--expected-epoch", "0", "--sponsor", root});
  require_code(zero, 3);
  CPE_REQUIRE_MSG(contains(zero, "rejected code=epoch.zero retryable=false detail="), zero.text);
  const Outcome accepted = cli({"validate", "--store", path, "--token", root, "--scope", "epoch.advance"});
  require_code(accepted, 0);
  CPE_REQUIRE_EQ(accepted.text, std::string("validation accepted=true\n"));
  const Outcome uncovered = cli({"validate", "--store", path, "--token", root, "--scope", "facility.topology"});
  require_code(uncovered, 3);
  CPE_REQUIRE_MSG(contains(uncovered, "validation accepted=false code=authority.scope_not_granted detail="),
                  uncovered.text);
  write_bytes(store.file(std::string(StoreLayout::snapshot_file)), "damaged");
  const Outcome damaged = cli({"status", "--store", path});
  require_code(damaged, 1);
  CPE_REQUIRE_MSG(contains(damaged, "failure code=integrity."), damaged.text);
}

CPE_TEST(contract_tool, recovery_that_refuses_damage_writes_nothing) {
  TestAuthority store;
  store.close();
  write_bytes(store.file(std::string(StoreLayout::snapshot_file)), "damaged");
  std::filesystem::remove(store.file(std::string(StoreLayout::lock_file)));
  for (const std::vector<std::string>& policy :
       {std::vector<std::string>{}, std::vector<std::string>{"--recovery-policy", "refuse-on-damage"}}) {
    std::vector<std::string> arguments{"recovery", "--store", utf8(store.store())};
    arguments.insert(arguments.end(), policy.begin(), policy.end());
    require_code(cli(arguments), 1);
    CPE_REQUIRE_EQ(read_bytes(store.file(std::string(StoreLayout::snapshot_file))), std::string("damaged"));
    CPE_REQUIRE(!std::filesystem::exists(store.file(std::string(StoreLayout::lock_file))));
    CPE_REQUIRE(!std::filesystem::exists(store.file(std::string(StoreLayout::quarantine_directory))));
  }
}
