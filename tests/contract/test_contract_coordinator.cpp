// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// Contract cases of the coordinator: what it authorizes, what it commits, and
// what a restart makes of it.

#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <thread>

#include "contract_fabric.hpp"

using contract::Fabric;
using contract::Identity;
using contract::kChunk;
using contract::need;
using contract::ScriptedEndpoint;
using smf::MovementState;
using smf::ReasonCode;

namespace {

/// A movement from a real source to a destination that the case speaks for,
/// stopped right after the destination was told to start.
struct Held {
  explicit Held(Fabric& fabric_in, std::uint64_t seed = 1)
      : fabric(fabric_in),
        source(fabric.endpoint("source")),
        destination(*fabric.coordinator, Identity::fresh("destination")) {
    destination.enroll();
    destination.contents = smftest::pattern_bytes(seed, 3U * kChunk);
    destination.object = Fabric::publish(*source, "contract/held", 1, destination.contents);
  }
  void begin() {
    id = fabric.submit(destination.object, "source", "destination");
    order = destination.serve_until<smf::ExecuteMovement>();
  }
  /// Reports the bytes, answers the verification, and commits when asked to.
  [[nodiscard]] smf::MovementRecord finish() {
    destination.report_arrival(order);
    std::thread answers([this]() {
      try {
        const auto request = destination.serve_until<smf::CommitRequest>();
        commit_requested = true;
        smf::CommitResult result;
        result.movement_id = request.movement_id;
        result.movement_generation = request.movement_generation;
        result.marker_digest = smf::sha256(std::string_view("marker"));
        destination.link().send(result);
      } catch (const std::exception&) {
        // Nobody asked before the case hung up.
      }
    });
    const smf::MovementRecord record = fabric.conclude(id);
    destination.link().hang_up();
    answers.join();
    return record;
  }
  Fabric& fabric;
  std::unique_ptr<smf::EndpointAgent> source;
  ScriptedEndpoint destination;
  smf::MovementId id;
  smf::ExecuteMovement order;
  std::atomic<bool> commit_requested{false};
};

[[nodiscard]] smf::StateObjectDescriptor version(const std::string& content, std::uint64_t generation) {
  return smf::StateObjectDescriptor::create(smf::StateKind::KV, "contract/version",
                                            smf::StateGeneration(generation), smf::sha256(content), 8192, kChunk,
                                            smf::kEpoch2026, "case")
      .value();
}

/// Evidence that the destination of a case supports its object.
[[nodiscard]] smf::CompatibilityEvidence support_for(const smf::StateObjectDescriptor& object) {
  smf::CompatibilityEvidence evidence;
  evidence.object_id = object.object_id;
  evidence.state_generation = object.generation;
  evidence.content_digest = object.content_digest;
  evidence.destination = contract::named("destination");
  evidence.verdict = smf::CompatibilityVerdict::SUPPORTED;
  evidence.contract = "case";
  return evidence;
}

}  // namespace

SMF_TEST(contract_coordinator, a_newer_generation_supersedes_a_movement_under_way) {
  Fabric fabric("contract-supersede");
  Held held(fabric);
  held.begin();
  (void)Fabric::publish(*held.source, "contract/held", 2, smftest::pattern_bytes(2, kChunk));
  SMF_CHECK_EQ(held.finish().state, MovementState::SUPERSEDED);
  SMF_CHECK(!held.commit_requested);
}

SMF_TEST(contract_coordinator, a_movement_names_the_evidence_it_was_decided_on) {
  auto registry = std::make_shared<smf::CompatibilityRegistry>();
  Fabric fabric("contract-binding", [&](smf::CoordinatorConfig& config) { config.compatibility = registry; });
  Held held(fabric);
  const smf::CompatibilityEvidence evidence = support_for(held.destination.object);
  SMF_CHECK_OK(registry->publish(evidence, smf::kEpoch2026));
  held.begin();
  const auto published = registry->query(held.destination.object, evidence.destination);
  SMF_CHECK_OK(published);
  SMF_CHECK(need(fabric.coordinator->query(held.id)).compatibility_evidence == published.value().evidence_digest);
}

SMF_TEST(contract_coordinator, evidence_that_is_withdrawn_stops_the_commit) {
  auto registry = std::make_shared<smf::CompatibilityRegistry>();
  Fabric fabric("contract-evidence", [&](smf::CoordinatorConfig& config) { config.compatibility = registry; });
  Held held(fabric);
  const smf::CompatibilityEvidence evidence = support_for(held.destination.object);
  SMF_CHECK_OK(registry->publish(evidence, smf::kEpoch2026));
  held.begin();
  SMF_CHECK_OK(registry->withdraw(evidence.object_id, evidence.state_generation, evidence.destination));
  const smf::MovementRecord record = held.finish();
  SMF_CHECK_EQ(record.state, MovementState::FAILED);
  SMF_CHECK_EQ(record.last_reason, ReasonCode::COMPATIBILITY_EVIDENCE_MISSING);
  SMF_CHECK(!held.commit_requested);
}

SMF_TEST(contract_coordinator, the_marker_of_another_movement_proves_no_commit) {
  const smf::Bytes contents = smftest::pattern_bytes(1, 2U * kChunk);
  const auto object = smf::StateObjectDescriptor::create(
                          smf::StateKind::KV, "contract/foreign", smf::StateGeneration(1),
                          smf::sha256(smf::as_bytes(contents)), contents.size(), kChunk, smf::kEpoch2026, "case")
                          .value();
  // The previous coordinator ended while this movement was at its commit barrier.
  smf::MovementRecord record = smftest::make_record(object, "source", "destination");
  for (const MovementState step : {MovementState::AUTHORIZED, MovementState::TRANSFERRING,
                                   MovementState::BYTES_ARRIVED, MovementState::VERIFIED}) {
    SMF_CHECK_OK(smf::apply_transition(record, step, smf::MovementDecision::allow(),
                                         smf::ProvenanceEventKind::PROGRESS, smf::kEpoch2026));
  }
  Fabric fabric("contract-foreign", [&](smf::CoordinatorConfig& config) {
    smf::MovementStoreOptions options;
    options.directory = config.state_directory;
    need(need(smf::MovementStore::open(options))->put(record));
  });
  const auto destination = fabric.endpoint("destination");
  // The version is committed at the destination, but not by this movement.
  need(destination->publish_bytes(smf::StateKind::KV, "contract/foreign", smf::StateGeneration(1),
                                  smf::as_bytes(contents), "case", true));
  const auto reconciled = fabric.coordinator->reconcile(record.id);
  SMF_CHECK_OK(reconciled);
  SMF_CHECK_EQ(reconciled.value().state, MovementState::FAILED);
  SMF_CHECK_EQ(reconciled.value().last_reason, ReasonCode::COMMIT_ALREADY_EXISTS);
}

SMF_TEST(contract_coordinator, the_topology_generation_advances_over_a_restart) {
  Fabric fabric("contract-topology");
  for (int round = 0; round < 3; ++round) (void)fabric.endpoint("restless");
  const smf::TopologyGeneration before = fabric.coordinator->topology_generation();
  fabric.coordinator.reset();
  fabric.start();
  SMF_CHECK(fabric.coordinator->topology_generation() > before);
}

SMF_TEST(contract_coordinator, another_policy_is_another_generation) {
  Fabric fabric("contract-policy");
  SMF_CHECK_EQ(fabric.coordinator->policy_generation().value(), std::uint64_t{1});
  fabric.coordinator.reset();
  fabric.config.policy.max_attempts = 7;
  fabric.start();
  SMF_CHECK_EQ(fabric.coordinator->policy_generation().value(), std::uint64_t{2});
  fabric.coordinator.reset();
  fabric.start();  // the same policy again
  SMF_CHECK_EQ(fabric.coordinator->policy_generation().value(), std::uint64_t{2});
}

SMF_TEST(contract_coordinator, a_session_registers_only_the_process_it_is) {
  Fabric fabric("contract-register");
  ScriptedEndpoint session(*fabric.coordinator, Identity::fresh("honest"));
  bool registered = true;
  try {
    session.enroll(Identity::fresh("victim"));
  } catch (const std::exception&) {
    registered = false;
  }
  SMF_CHECK(!registered);
  SMF_CHECK_EQ(fabric.coordinator->topology_report().endpoints.size(), std::size_t{0});
}

SMF_TEST(contract_coordinator, a_generation_has_one_content) {
  Fabric fabric("contract-content");
  ScriptedEndpoint endpoint(*fabric.coordinator, Identity::fresh("source"));
  endpoint.enroll();
  SMF_CHECK_EQ(endpoint.announce(version("first", 1)), ReasonCode::OK);
  SMF_CHECK_EQ(endpoint.announce(version("other", 1)), ReasonCode::STALE_STATE_GENERATION);
  SMF_CHECK_EQ(endpoint.announce(version("other", 2)), ReasonCode::OK);
}

SMF_TEST(contract_coordinator, a_replaced_incarnation_announces_nothing) {
  Fabric fabric("contract-replaced");
  ScriptedEndpoint first(*fabric.coordinator, Identity::fresh("source", 1));
  first.enroll();
  ScriptedEndpoint second(*fabric.coordinator, Identity::fresh("source", 2));
  second.enroll();
  SMF_CHECK_EQ(first.announce(version("late", 5)), ReasonCode::STALE_SESSION);
  SMF_CHECK_EQ(second.announce(version("current", 1)), ReasonCode::OK);
}

SMF_TEST(contract_coordinator, every_holder_of_a_version_can_be_its_source) {
  Fabric fabric("contract-holders");
  const auto one = fabric.endpoint("one");
  const auto two = fabric.endpoint("two");
  const auto destination = fabric.endpoint("destination");
  const smf::Bytes contents = smftest::pattern_bytes(1, 2U * kChunk);
  const auto object = Fabric::publish(*one, "contract/shared", 1, contents);
  (void)Fabric::publish(*two, "contract/shared", 1, contents);
  const auto accepted = fabric.ask(object, "one", "destination");
  SMF_CHECK_OK(accepted);
  SMF_CHECK_EQ(fabric.conclude(accepted.value().movement_id).state, MovementState::COMMITTED);
}

SMF_TEST(contract_coordinator, only_so_many_movements_are_in_flight) {
  Fabric fabric("contract-flight",
                [](smf::CoordinatorConfig& config) { config.policy.max_movements_in_flight = 1; });
  Held held(fabric);
  held.begin();
  SMF_CHECK_CODE(fabric.ask(held.destination.object, "source", "destination"), ReasonCode::TOO_MANY_MOVEMENTS);
  held.destination.link().send(ScriptedEndpoint::result_for(held.order, MovementState::FAILED));
  (void)fabric.conclude(held.id);
  SMF_CHECK_OK(fabric.ask(held.destination.object, "source", "destination"));
}

SMF_TEST(contract_coordinator, the_policy_decides_about_state_of_unknown_kind) {
  Fabric fabric("contract-kind", [](smf::CoordinatorConfig& config) { config.policy.allow_unknown_kind = false; });
  const auto source = fabric.endpoint("source");
  const auto destination = fabric.endpoint("destination");
  const auto object = Fabric::publish(*source, "contract/unknown", 1, smftest::pattern_bytes(1, kChunk),
                                      smf::StateKind::UNKNOWN);
  SMF_CHECK_CODE(fabric.ask(object, "source", "destination"), ReasonCode::POLICY_VIOLATION);
}

SMF_TEST(contract_coordinator, a_movement_has_its_own_size_bound) {
  Fabric fabric("contract-size",
                [](smf::CoordinatorConfig& config) { config.policy.max_movement_bytes = kChunk; });
  const auto source = fabric.endpoint("source");
  const auto destination = fabric.endpoint("destination");
  const auto object = Fabric::publish(*source, "contract/large", 1, smftest::pattern_bytes(1, 2U * kChunk));
  SMF_CHECK_CODE(fabric.ask(object, "source", "destination"), ReasonCode::POLICY_VIOLATION);
}

SMF_TEST(contract_coordinator, an_empty_object_can_move) {
  Fabric fabric("contract-empty", [](smf::CoordinatorConfig& config) { config.io_budget_millis = 1500; });
  const auto source = fabric.endpoint("source");
  const auto destination = fabric.endpoint("destination");
  const auto object = Fabric::publish(*source, "contract/empty", 1, {});
  SMF_CHECK_EQ(fabric.conclude(fabric.submit(object, "source", "destination")).state, MovementState::COMMITTED);
}

SMF_TEST(contract_coordinator, a_transfer_may_take_longer_than_a_message) {
  Fabric fabric("contract-slow", [](smf::CoordinatorConfig& config) { config.io_budget_millis = 500; });
  Held held(fabric);
  held.begin();
  for (int beat = 0; beat < 12; ++beat) {
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    held.destination.link().beat();
  }
  smf::AttemptResult result = ScriptedEndpoint::result_for(held.order, MovementState::FAILED);
  result.code = ReasonCode::SOURCE_REJECTED;
  held.destination.link().send(result);
  const smf::MovementRecord record = fabric.conclude(held.id);
  SMF_CHECK_EQ(record.state, MovementState::FAILED);
  SMF_CHECK_EQ(record.last_reason, ReasonCode::SOURCE_REJECTED);
}

SMF_TEST(contract_coordinator, another_amount_of_data_is_a_failed_attempt) {
  Fabric fabric("contract-amount");
  Held held(fabric);
  held.begin();
  held.destination.object.chunk_count += 5;
  held.destination.report_arrival(held.order);
  const smf::MovementRecord record = fabric.conclude(held.id);
  SMF_CHECK_EQ(record.state, MovementState::FAILED);
  SMF_CHECK_EQ(record.last_reason, ReasonCode::BYTE_COUNT_MISMATCH);
}

SMF_TEST(contract_coordinator, an_unknown_outcome_is_not_counted_as_a_failure) {
  Fabric fabric("contract-unknown");
  Held held(fabric);
  held.begin();
  held.destination.link().hang_up();
  const smf::MovementRecord record = fabric.conclude(held.id);
  SMF_CHECK_EQ(record.state, MovementState::OUTCOME_UNKNOWN);
  SMF_CHECK_EQ(record.provenance.events().back().kind, smf::ProvenanceEventKind::OUTCOME_UNKNOWN);
  SMF_CHECK_EQ(fabric.coordinator->counters().outcomes_unknown, std::uint64_t{1});
  SMF_CHECK_EQ(fabric.coordinator->counters().movements_failed, std::uint64_t{0});
}

SMF_TEST(contract_coordinator, a_short_history_does_not_stop_a_commit) {
  Fabric fabric("contract-history",
                [](smf::CoordinatorConfig& config) { config.policy.max_provenance_events = 3; });
  const auto source = fabric.endpoint("source");
  const auto destination = fabric.endpoint("destination");
  const auto object = Fabric::publish(*source, "contract/short", 1, smftest::pattern_bytes(1, kChunk));
  const smf::MovementRecord record = fabric.conclude(fabric.submit(object, "source", "destination"));
  SMF_CHECK_EQ(record.state, MovementState::COMMITTED);
  SMF_CHECK_EQ(record.provenance.events().back().kind, smf::ProvenanceEventKind::COMMITTED);
}

SMF_TEST(contract_coordinator, a_port_in_use_is_not_shared) {
  const smf::TcpListener first = need(smf::TcpListener::bind(contract::loopback()));
  SMF_CHECK(!smf::TcpListener::bind(first.address()).ok());
}
