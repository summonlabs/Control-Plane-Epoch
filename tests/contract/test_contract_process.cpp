// Control Plane Epoch 1.0.0 - Summon Software Labs
// One authority process and its controllers: what a wrong command line, a taken
// port, a lost pipe, or an unwritable file does to the domain.
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "test_harness.hpp"
#include "test_support.hpp"

namespace {

using namespace dccp::epoch;
using cpe_test::ChildProcess;
using cpe_test::TempDirectory;

constexpr const char* kScopes = "authority.grant,authority.revoke,epoch.advance,facility.state";

[[nodiscard]] std::string utf8(const std::filesystem::path& path) {
  const std::u8string text = path.u8string();
  return std::string(reinterpret_cast<const char*>(text.data()), text.size());
}

[[nodiscard]] std::string read_bytes(const std::filesystem::path& path) {
  std::ifstream stream(path, std::ios::binary);
  std::ostringstream bytes;
  bytes << stream.rdbuf();
  return bytes.str();
}

struct Outcome {
  int code = 0;
  std::string text;
};

[[nodiscard]] bool contains(const Outcome& outcome, const std::string& text) {
  return outcome.text.find(text) != std::string::npos;
}

void require_code(const Outcome& outcome, int code) {
  CPE_REQUIRE_MSG(outcome.code == code, "exit code " + std::to_string(outcome.code) + " instead of " +
                                            std::to_string(code) + ":\n" + outcome.text.substr(0, 600));
}

[[nodiscard]] std::vector<std::string> initializing(const std::filesystem::path& store, const std::string& domain) {
  return {"--store", utf8(store), "--init", "--domain", domain, "--root", "root", "--scopes", kScopes};
}

/// An authority process, read until it serves or ends.
class Runtime {
 public:
  explicit Runtime(const std::vector<std::string>& arguments)
      : process_(CONTROL_PLANE_EPOCH_AUTHORITY_EXE, arguments) {
    while (true) {
      const std::optional<std::string> line = process_.read_line();
      if (!line.has_value()) {
        start_.code = process_.wait();
        return;
      }
      start_.text += *line + '\n';
      const std::string ready = "authority-ready endpoint=";
      if (line->rfind(ready, 0) == 0) {
        endpoint_ = line->substr(ready.size(), line->find(' ', ready.size()) - ready.size());
        return;
      }
    }
  }

  [[nodiscard]] bool serves() const { return !endpoint_.empty(); }
  [[nodiscard]] const std::string& endpoint() const { return endpoint_; }
  [[nodiscard]] const Outcome& start() const { return start_; }

  [[nodiscard]] Outcome controller(const std::string& name, const std::string& action,
                                   const std::vector<std::string>& more = {}) const {
    std::vector<std::string> arguments{"--endpoint", endpoint_, "--controller", name, "--action", action};
    arguments.insert(arguments.end(), more.begin(), more.end());
    ChildProcess child(CONTROL_PLANE_EPOCH_CONTROLLER_EXE, arguments);
    Outcome outcome;
    for (const std::string& line : child.read_all_lines()) {
      outcome.text += line + '\n';
    }
    outcome.code = child.wait();
    return outcome;
  }

 private:
  ChildProcess process_;
  Outcome start_;
  std::string endpoint_;
};

/// A runtime with a root token and a worker that holds a mutation token.
struct Facility {
  TempDirectory directory;
  std::filesystem::path store = directory.file("store");
  std::filesystem::path root = directory.file("root.token");
  std::filesystem::path worker = directory.file("worker.token");
  std::unique_ptr<Runtime> runtime;

  Facility() {
    runtime = std::make_unique<Runtime>(initializing(store, "alpha"));
    CPE_REQUIRE_MSG(runtime->serves(), runtime->start().text);
    require_code(runtime->controller("root", "acquire", {"--scopes", "authority.grant,authority.revoke,epoch.advance",
                                                         "--save-token", utf8(root)}),
                 0);
    require_code(runtime->controller("worker", "acquire", {"--scopes", "facility.state,authority.grant",
                                                           "--sponsor-file", utf8(root), "--save-token",
                                                           utf8(worker)}),
                 0);
  }

  [[nodiscard]] Outcome validate_worker() const {
    return runtime->controller("worker", "validate", {"--token-file", utf8(worker), "--scope", "facility.state"});
  }
};

}  // namespace

CPE_TEST(contract_process, a_wrong_acquisition_does_not_supersede_the_controller) {
  const Facility facility;
  const Runtime& runtime = *facility.runtime;
  require_code(facility.validate_worker(), 0);
  const std::string sponsor = utf8(facility.root);
  require_code(runtime.controller("worker", "acquire", {"--sponsor-file", sponsor}), 2);
  require_code(runtime.controller("worker", "acquire", {"--scopes", "facility.state,", "--sponsor-file", sponsor}), 2);
  require_code(runtime.controller("worker", "acquire", {"--scopes", "facility.state", "--sponsor-file",
                                                        utf8(facility.directory.file("absent.token"))}),
               2);
  require_code(runtime.controller("worker", "acquire", {"--scopes", "facility.state", "--class", "mutaton",
                                                        "--sponsor-file", sponsor}),
               3);
  require_code(runtime.controller("worker", "acquire", {"--scopes", "facility state", "--sponsor-file", sponsor}), 3);
  const Outcome still = facility.validate_worker();
  require_code(still, 0);
  CPE_REQUIRE_MSG(contains(still, "validation accepted=true\n"), still.text);
}

CPE_TEST(contract_process, a_grant_without_its_target_revokes_nobody) {
  const Facility facility;
  require_code(facility.runtime->controller(
                   "root", "revoke",
                   {"--token-file", utf8(facility.root), "--target-controller", "worker", "--grant", "99"}),
               2);
  require_code(facility.validate_worker(), 0);
}

CPE_TEST(contract_process, validate_honours_the_class_of_the_token) {
  const Facility facility;
  const std::filesystem::path file = facility.directory.file("observer.token");
  require_code(facility.runtime->controller("observer", "acquire",
                                            {"--scopes", "facility.state", "--class", "observation",
                                             "--sponsor-file", utf8(facility.root), "--save-token", utf8(file)}),
               0);
  const Outcome observed = facility.runtime->controller(
      "observer", "validate", {"--token-file", utf8(file), "--scope", "facility.state", "--class", "observation"});
  require_code(observed, 0);
  CPE_REQUIRE_MSG(contains(observed, "validation accepted=true\n"), observed.text);
  require_code(facility.runtime->controller(
                   "worker", "validate",
                   {"--token-file", utf8(facility.worker), "--scope", "facility.state", "--class", "observation"}),
               3);
}

CPE_TEST(contract_process, an_unknown_action_contacts_nobody) {
  TempDirectory directory;
  Runtime runtime({"--store", utf8(directory.file("store")), "--init", "--domain", "alpha", "--root", "root",
                   "--scopes", kScopes});
  CPE_REQUIRE_MSG(runtime.serves(), runtime.start().text);
  const Outcome unknown = runtime.controller("c", "statsu");
  require_code(unknown, 2);
  CPE_REQUIRE_MSG(!contains(unknown, "controller-endpoint "), unknown.text);
  const Outcome incomplete = runtime.controller("c", "advance", {"--epoch", "1"});
  require_code(incomplete, 2);
  CPE_REQUIRE_MSG(!contains(incomplete, "controller-endpoint "), incomplete.text);
}

CPE_TEST(contract_process, init_never_serves_another_domain_than_it_names) {
  TempDirectory directory;
  const std::filesystem::path store = directory.file("store");
  {
    const Runtime first(initializing(store, "alpha"));
    CPE_REQUIRE_MSG(first.serves(), first.start().text);
  }
  {
    const Runtime other(initializing(store, "beta"));
    CPE_REQUIRE_MSG(!other.serves(), other.start().text);
    require_code(other.start(), 3);
    CPE_REQUIRE_MSG(contains(other.start(), "rejected code=persistence.already_initialized "),
                    other.start().text);
  }
  {
    std::vector<std::string> arguments = initializing(store, "alpha");
    arguments[6] = "another-root";
    const Runtime other(arguments);
    CPE_REQUIRE_MSG(!other.serves(), other.start().text);
    require_code(other.start(), 3);
  }
  {
    std::vector<std::string> arguments = initializing(store, "alpha");
    arguments.back() = std::string(kScopes) + ",facility.power";
    const Runtime other(arguments);
    CPE_REQUIRE_MSG(!other.serves(), other.start().text);
    require_code(other.start(), 3);
  }
  std::vector<std::string> same = initializing(store, "alpha");
  same.back() = "facility.state,epoch.advance,authority.revoke,authority.grant";
  const Runtime again(same);
  CPE_REQUIRE_MSG(again.serves() && contains(again.start(), "authority-init skipped=already-initialized\n"),
                  again.start().text);
  const Runtime bare({"--store", utf8(directory.file("copy")), "--read-only"});
  CPE_REQUIRE(!bare.serves());
  CPE_REQUIRE(!std::filesystem::exists(directory.file("copy")));
}

CPE_TEST(contract_process, a_taken_port_initializes_no_domain) {
  TempDirectory directory;
  const Runtime first(initializing(directory.file("first"), "alpha"));
  CPE_REQUIRE_MSG(first.serves(), first.start().text);
  const std::filesystem::path store = directory.file("second");
  std::vector<std::string> arguments = initializing(store, "beta");
  arguments.push_back("--port");
  arguments.push_back(first.endpoint().substr(first.endpoint().rfind(':') + 1));
  const Runtime second(arguments);
  CPE_REQUIRE_MSG(!second.serves(), second.start().text);
  require_code(second.start(), 1);
  CPE_REQUIRE_MSG(contains(second.start(), "failure code="), second.start().text);
  CPE_REQUIRE(!std::filesystem::exists(store / std::string(StoreLayout::snapshot_file)));
}

CPE_TEST(contract_process, a_port_file_names_the_endpoint_or_the_start_fails) {
  TempDirectory directory;
  const std::filesystem::path file = directory.file("port");
  std::vector<std::string> arguments = initializing(directory.file("store"), "alpha");
  arguments.push_back("--port-file");
  arguments.push_back(utf8(file));
  {
    const Runtime runtime(arguments);
    CPE_REQUIRE_MSG(runtime.serves(), runtime.start().text);
    CPE_REQUIRE_EQ(read_bytes(file), runtime.endpoint() + "\n");
  }
  arguments.back() = utf8(directory.file("missing") / "port");
  const Runtime refused(arguments);
  CPE_REQUIRE_MSG(!refused.serves(), refused.start().text);
  require_code(refused.start(), 1);
  CPE_REQUIRE_MSG(contains(refused.start(), "failure code=io.write_failed "), refused.start().text);
}

CPE_TEST(contract_process, a_token_that_cannot_be_saved_is_an_io_failure) {
  const Facility facility;
  const Outcome outcome = facility.runtime->controller(
      "worker", "acquire",
      {"--scopes", "facility.state", "--sponsor-file", utf8(facility.root), "--save-token",
       utf8(facility.directory.file("missing") / "worker.token")});
  require_code(outcome, 1);
  CPE_REQUIRE_MSG(contains(outcome, "failure code=io.write_failed "), outcome.text);
  CPE_REQUIRE_MSG(!contains(outcome, "authority-token-file="), outcome.text);
}

CPE_TEST(contract_process, saving_a_token_touches_no_other_file) {
  const Facility facility;
  const std::filesystem::path neighbour = facility.directory.file("worker.token.tmp");
  {
    std::ofstream stream(neighbour, std::ios::binary);
    stream << "mine";
  }
  require_code(facility.runtime->controller("worker", "acquire",
                                            {"--scopes", "facility.state", "--sponsor-file", utf8(facility.root),
                                             "--save-token", utf8(facility.worker), "--persist-local",
                                             utf8(facility.directory.file("local.token"))}),
               0);
  CPE_REQUIRE_EQ(read_bytes(neighbour), std::string("mine"));
  CPE_REQUIRE_EQ(read_bytes(facility.directory.file("local.token")), read_bytes(facility.worker));
  require_code(facility.validate_worker(), 0);
}

CPE_TEST(contract_process, an_action_that_never_ran_is_no_success) {
  const Facility facility;
  ChildProcess child(CONTROL_PLANE_EPOCH_CONTROLLER_EXE,
                     {"--endpoint", facility.runtime->endpoint(), "--controller", "root", "--action", "advance",
                      "--token-file", utf8(facility.root), "--epoch", "1", "--await-stdin"});
  child.close_stdin();
  std::string text;
  for (const std::string& line : child.read_all_lines()) {
    text += line + '\n';
  }
  const int code = child.wait();
  CPE_REQUIRE_MSG(text.find("controller-trigger-eof\n") != std::string::npos, text);
  CPE_REQUIRE_EQ(code, 1);
  const Outcome status = facility.runtime->controller("observer", "status");
  CPE_REQUIRE_MSG(contains(status, " epoch=1 "), status.text);
}

CPE_TEST(contract_process, a_result_nobody_receives_is_no_success) {
  const Facility facility;
  ChildProcess child(CONTROL_PLANE_EPOCH_CONTROLLER_EXE,
                     {"--endpoint", facility.runtime->endpoint(), "--controller", "observer", "--action", "status",
                      "--await-stdin"});
  while (true) {
    const std::optional<std::string> line = child.read_line();
    CPE_REQUIRE(line.has_value());
    if (*line == "controller-awaiting-trigger") {
      break;
    }
  }
  child.close_stdout();
  child.write_line("go");
  CPE_REQUIRE(child.wait() != 0);
}

CPE_TEST(contract_process, children_started_side_by_side_all_end_their_output) {
  TempDirectory directory;
  const Runtime runtime(initializing(directory.file("store"), "alpha"));
  CPE_REQUIRE_MSG(runtime.serves(), runtime.start().text);
  std::vector<Outcome> outcomes(8);
  std::vector<std::thread> threads;
  for (std::size_t index = 0; index < outcomes.size(); ++index) {
    threads.emplace_back([&runtime, &outcomes, index] {
      for (int round = 0; round < 3; ++round) {
        try {
          outcomes[index] = runtime.controller("c" + std::to_string(index), "register");
        } catch (const std::exception& error) {
          outcomes[index].code = -1;
          outcomes[index].text = error.what();
        }
      }
    });
  }
  for (std::thread& thread : threads) {
    thread.join();
  }
  for (const Outcome& outcome : outcomes) {
    require_code(outcome, 0);
    CPE_REQUIRE_MSG(contains(outcome, " incarnation=3 "), outcome.text);
  }
}
