// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// Contract cases of an endpoint: its link, its grants, its transfers, and what
// it publishes.

#include <chrono>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "contract_fabric.hpp"

using contract::Fabric;
using contract::Identity;
using contract::kChunk;
using contract::Link;
using contract::need;
using contract::ScriptedCoordinator;
using smf::MovementState;
using smf::ReasonCode;

namespace {

/// A real endpoint under a coordinator that the case speaks for.
struct Stage {
  explicit Stage(const std::string& label, const std::string& name,
                 const std::function<void(smf::EndpointAgentConfig&)>& adjust = {}, std::uint32_t window = 8)
      : dir(label) {
    smf::EndpointAgentConfig config = contract::agent_config(coordinator.address(), name, dir.path());
    if (adjust) adjust(config);
    agent = need(smf::EndpointAgent::start(config));
    coordinator.admit(*agent, window);
  }
  [[nodiscard]] smf::StateObjectDescriptor hold(const smf::Bytes& contents) const {
    smf::StateObjectDescriptor object;
    need(agent->publish_bytes(smf::StateKind::KV, "contract/held", smf::StateGeneration(1),
                              smf::as_bytes(contents), "case", true, &object));
    return object;
  }
  smftest::TempDir dir;
  ScriptedCoordinator coordinator;
  std::unique_ptr<smf::EndpointAgent> agent;
};

[[nodiscard]] smf::StateObjectDescriptor some_object() {
  return smftest::make_descriptor(smf::StateKind::KV, "contract/elsewhere", 1, 5U * kChunk, kChunk);
}

[[nodiscard]] smf::DataBegin begin_of(const smf::TransferGrant& grant) {
  smf::DataBegin begin;
  begin.nonce = smf::Digest(grant.grant_nonce.bytes());
  begin.movement_id = grant.movement_id;
  begin.movement_generation = grant.movement_generation;
  begin.attempt = grant.attempt;
  begin.object = grant.object;
  begin.destination = grant.destination;
  begin.destination_incarnation = grant.destination_incarnation;
  return begin;
}

/// A source that delivers as much as the case wants.
struct ScriptedSource {
  explicit ScriptedSource(std::uint32_t chunks)
      : contents(smftest::pattern_bytes(11, chunks * kChunk)),
        object(smf::StateObjectDescriptor::create(smf::StateKind::KV, "contract/delivered", smf::StateGeneration(1),
                                                  smf::sha256(smf::as_bytes(contents)), contents.size(), kChunk,
                                                  smf::kEpoch2026, "case")
                   .value()),
        listener(need(smf::TcpListener::bind(contract::loopback()))) {}

  /// Gives and orders an attempt, and returns the session the destination opens.
  [[nodiscard]] Link attempt(Stage& stage, const smf::TransferGrant& grant) {
    SMF_CHECK_EQ(stage.coordinator.give(grant), ReasonCode::OK);
    stage.coordinator.order(grant);
    (void)stage.coordinator.link().expect<smf::TopologyRequest>();
    const smf::SocketAddress address = listener.address();
    stage.coordinator.locate(self, &address);
    Link data(need(listener.accept(5000)));
    data.welcome(self);
    return data;
  }
  static void accept(Link& data, const smf::DataBegin& begin, std::uint32_t from) {
    smf::DataBeginAck ack;
    ack.nonce = begin.nonce;
    ack.resume_from_chunk = from;
    ack.resume_from_offset = from * kChunk;
    data.send(ack);
  }
  void deliver(Link& data, const smf::TransferGrant& grant, std::uint32_t from, std::uint32_t to) const {
    for (std::uint32_t index = from; index < to; ++index) {
      smf::DataChunk chunk;
      chunk.movement_id = grant.movement_id;
      chunk.attempt = grant.attempt;
      chunk.chunk_index = index;
      chunk.chunk_offset = index * kChunk;
      chunk.chunk_length = kChunk;
      chunk.payload.assign(contents.begin() + static_cast<std::ptrdiff_t>(index * kChunk),
                           contents.begin() + static_cast<std::ptrdiff_t>((index + 1U) * kChunk));
      chunk.chunk_digest = smf::compute_chunk_digest(object.object_id, object.generation, index, chunk.chunk_offset,
                                                     kChunk, smf::as_bytes(chunk.payload));
      data.send(chunk);
    }
  }
  void end(Link& data, const smf::TransferGrant& grant) const {
    smf::DataEnd message;
    message.movement_id = grant.movement_id;
    message.attempt = grant.attempt;
    message.total_chunks = object.chunk_count;
    message.total_bytes = object.total_bytes;
    message.content_digest = object.content_digest;
    data.send(message);
    SMF_CHECK_EQ(data.expect<smf::DataResult>().code, ReasonCode::OK);
  }
  /// The first attempt of a movement, cut off after some chunks.
  [[nodiscard]] smf::TransferGrant cut_off_after(Stage& stage, std::uint32_t chunks) {
    const auto first = ScriptedCoordinator::grant(object, self, Identity::of(*stage.agent));
    {
      Link data = attempt(stage, first);
      accept(data, data.expect<smf::DataBegin>(), 0);
      deliver(data, first, 0, chunks);
      data.hang_up();
    }
    SMF_CHECK_EQ(stage.coordinator.link().expect<smf::AttemptResult>().state, MovementState::FAILED);
    smf::TransferGrant second = first;
    smf::IdIssuer issuer;
    second.attempt = issuer.new_attempt_id();
    second.grant_nonce = issuer.new_nonce();
    need(second.sign(smf::as_bytes(contract::secret())));
    return second;
  }
  Identity self = Identity::fresh("source");
  smf::Bytes contents;
  smf::StateObjectDescriptor object;
  smf::TcpListener listener;
};

}  // namespace

SMF_TEST(contract_endpoint, a_retry_continues_behind_the_verified_prefix) {
  Stage stage("contract-resume", "destination");
  ScriptedSource source(5);
  const auto second = source.cut_off_after(stage, 2);
  Link data = source.attempt(stage, second);
  const auto begin = data.expect<smf::DataBegin>();
  SMF_CHECK_EQ(begin.resume_from_chunk, 2U);
  SMF_CHECK_EQ(begin.resume_from_offset, 2U * kChunk);
  ScriptedSource::accept(data, begin, 2);
  source.deliver(data, second, 2, 5);
  source.end(data, second);
  SMF_CHECK_EQ(stage.coordinator.link().expect<smf::AttemptResult>().state, MovementState::BYTES_ARRIVED);
}

SMF_TEST(contract_endpoint, a_refused_prefix_is_transferred_from_the_start) {
  Stage stage("contract-no-resume", "destination");
  ScriptedSource source(5);
  const auto second = source.cut_off_after(stage, 2);
  Link data = source.attempt(stage, second);
  ScriptedSource::accept(data, data.expect<smf::DataBegin>(), 0);
  source.deliver(data, second, 0, 5);
  source.end(data, second);
  SMF_CHECK_EQ(stage.coordinator.link().expect<smf::AttemptResult>().state, MovementState::BYTES_ARRIVED);
}

SMF_TEST(contract_endpoint, an_idle_endpoint_stays_registered) {
  Fabric fabric("contract-idle", [](smf::CoordinatorConfig& config) { config.io_budget_millis = 400; });
  const auto agent = fabric.endpoint("idle");
  std::this_thread::sleep_for(std::chrono::milliseconds(1500));
  const auto endpoints = fabric.coordinator->topology_report().endpoints;
  SMF_REQUIRE(endpoints.size() == 1);
  SMF_CHECK(endpoints[0].live);
  SMF_CHECK(!agent->stopping());
}

SMF_TEST(contract_endpoint, an_endpoint_ends_with_its_coordinator) {
  Fabric fabric("contract-ends");
  const auto agent = fabric.endpoint("orphan");
  SMF_CHECK_OK(fabric.coordinator->stop());
  for (int wait = 0; wait < 100 && !agent->stopping(); ++wait) {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  SMF_CHECK(agent->stopping());
}

SMF_TEST(contract_endpoint, a_cancellation_that_arrives_first_holds) {
  Stage stage("contract-cancel-first", "destination");
  const auto grant = ScriptedCoordinator::grant(some_object(), Identity::fresh("source"), Identity::of(*stage.agent));
  stage.coordinator.link().send(smf::CancelRequest{grant.movement_id, grant.movement_generation});
  (void)stage.coordinator.link().expect<smf::CancelAck>();
  SMF_CHECK_EQ(stage.coordinator.give(grant), ReasonCode::OK);
  stage.coordinator.order(grant);
  SMF_CHECK_EQ(stage.coordinator.link().expect<smf::AttemptResult>().state, MovementState::CANCELLED);
}

SMF_TEST(contract_endpoint, a_used_grant_gives_its_place_back) {
  Stage stage("contract-grants", "destination",
              [](smf::EndpointAgentConfig& config) { config.policy.max_movements_in_flight = 1; });
  const Identity source = Identity::fresh("source");
  for (int movement = 0; movement < 5; ++movement) {
    const auto grant = ScriptedCoordinator::grant(some_object(), source, Identity::of(*stage.agent));
    SMF_CHECK_EQ(stage.coordinator.give(grant), ReasonCode::OK);
    stage.coordinator.order(grant);
    (void)stage.coordinator.link().expect<smf::TopologyRequest>();
    stage.coordinator.locate(source, nullptr);
    SMF_CHECK_EQ(stage.coordinator.link().expect<smf::AttemptResult>().code, ReasonCode::ENDPOINT_NOT_FOUND);
  }
}

SMF_TEST(contract_endpoint, a_refused_grant_is_answered) {
  Stage stage("contract-refused-grant", "destination");
  auto grant = ScriptedCoordinator::grant(some_object(), Identity::fresh("source"), Identity::of(*stage.agent));
  grant.policy_generation = smf::PolicyGeneration(9);
  need(grant.sign(smf::as_bytes(contract::secret())));
  SMF_CHECK_EQ(stage.coordinator.give(grant), ReasonCode::STALE_POLICY_GENERATION);
}

SMF_TEST(contract_endpoint, a_grant_for_another_incarnation_is_refused) {
  Stage stage("contract-other-incarnation", "destination");
  const auto grant =
      ScriptedCoordinator::grant(some_object(), Identity::fresh("source"), Identity::fresh("destination"));
  SMF_CHECK_EQ(stage.coordinator.give(grant), ReasonCode::STALE_INCARNATION);
}

SMF_TEST(contract_endpoint, a_refused_order_is_answered) {
  Stage stage("contract-refused-order", "destination");
  // Never given, so there is nothing to execute.
  const auto grant = ScriptedCoordinator::grant(some_object(), Identity::fresh("source"), Identity::of(*stage.agent));
  stage.coordinator.order(grant);
  const auto result = stage.coordinator.link().expect<smf::AttemptResult>();
  SMF_CHECK_EQ(result.state, MovementState::FAILED);
  SMF_CHECK_EQ(result.code, ReasonCode::AUTHORITY_MISMATCH);
}

SMF_TEST(contract_endpoint, only_so_many_movements_run_at_once) {
  Stage stage("contract-concurrent", "destination",
              [](smf::EndpointAgentConfig& config) { config.max_concurrent_movements = 1; });
  const Identity source = Identity::fresh("source");
  const auto first = ScriptedCoordinator::grant(some_object(), source, Identity::of(*stage.agent));
  const auto second = ScriptedCoordinator::grant(some_object(), source, Identity::of(*stage.agent));
  SMF_CHECK_EQ(stage.coordinator.give(first), ReasonCode::OK);
  stage.coordinator.order(first);
  (void)stage.coordinator.link().expect<smf::TopologyRequest>();  // it waits for the answer
  SMF_CHECK_EQ(stage.coordinator.give(second), ReasonCode::OK);
  stage.coordinator.order(second);
  const auto refused = stage.coordinator.link().expect<smf::AttemptResult>();
  SMF_CHECK(refused.attempt == second.attempt);
  SMF_CHECK_EQ(refused.code, ReasonCode::RESOURCE_EXHAUSTED);
}

SMF_TEST(contract_endpoint, movements_at_once_all_arrive) {
  Fabric fabric("contract-parallel", [](smf::CoordinatorConfig& config) { config.worker_threads = 4; });
  const auto source = fabric.endpoint("source");
  const auto destination = fabric.endpoint("destination");
  std::vector<smf::StateObjectDescriptor> objects;
  for (int index = 0; index < 12; ++index) {
    objects.push_back(Fabric::publish(*source, "contract/parallel-" + std::to_string(index), 1,
                                      smftest::pattern_bytes(static_cast<std::uint64_t>(index), 8U * kChunk)));
  }
  std::vector<smf::MovementId> movements;
  for (const auto& object : objects) movements.push_back(fabric.submit(object, "source", "destination"));
  for (const auto& id : movements) SMF_CHECK_EQ(fabric.conclude(id).state, MovementState::COMMITTED);
}

SMF_TEST(contract_endpoint, a_destination_that_lacks_only_the_end_can_resume) {
  Stage stage("contract-resume-end", "source");
  const auto object = stage.hold(smftest::pattern_bytes(3, 5U * kChunk));
  const Identity destination = Identity::fresh("destination");
  const auto grant = ScriptedCoordinator::grant(object, Identity::of(*stage.agent), destination);
  SMF_CHECK_EQ(stage.coordinator.give(grant), ReasonCode::OK);
  Link data(need(smf::TcpConnection::connect(stage.agent->data_address(), 5000)));
  data.greet(destination);
  smf::DataBegin begin = begin_of(grant);
  begin.resume_from_chunk = object.chunk_count;
  begin.resume_from_offset = object.total_bytes;
  data.send(begin);
  const auto ack = data.expect<smf::DataBeginAck>();
  SMF_CHECK_EQ(ack.code, ReasonCode::OK);
  SMF_CHECK_EQ(ack.resume_from_chunk, object.chunk_count);
  (void)data.expect<smf::DataEnd>();
}

SMF_TEST(contract_endpoint, another_incarnation_of_the_destination_gets_nothing) {
  Stage stage("contract-peer-incarnation", "source");
  const auto object = stage.hold(smftest::pattern_bytes(3, 2U * kChunk));
  const auto grant =
      ScriptedCoordinator::grant(object, Identity::of(*stage.agent), Identity::fresh("destination"));
  SMF_CHECK_EQ(stage.coordinator.give(grant), ReasonCode::OK);
  Link data(need(smf::TcpConnection::connect(stage.agent->data_address(), 5000)));
  data.greet(Identity::fresh("destination", 2));  // restarted meanwhile
  data.send(begin_of(grant));
  SMF_CHECK_EQ(data.expect<smf::DataBeginAck>().code, ReasonCode::STALE_INCARNATION);
}

SMF_TEST(contract_endpoint, both_ends_count_the_window_of_the_coordinator) {
  Stage stage("contract-window", "source", {}, 2);  // the endpoint's own policy says 8
  const auto object = stage.hold(smftest::pattern_bytes(3, 5U * kChunk));
  const Identity destination = Identity::fresh("destination");
  const auto grant = ScriptedCoordinator::grant(object, Identity::of(*stage.agent), destination);
  SMF_CHECK_EQ(stage.coordinator.give(grant), ReasonCode::OK);
  Link data(need(smf::TcpConnection::connect(stage.agent->data_address(), 5000)));
  data.greet(destination);
  data.send(begin_of(grant));
  SMF_CHECK_EQ(data.expect<smf::DataBeginAck>().code, ReasonCode::OK);
  (void)data.expect<smf::DataChunk>();
  (void)data.expect<smf::DataChunk>();
  data.stream().set_io_budget_millis(300);
  SMF_CHECK_EQ(data.stream().receive().status().code(), ReasonCode::IO_TIMEOUT);
  data.stream().set_io_budget_millis(5000);
  smf::DataChunkAck ack;
  ack.movement_id = grant.movement_id;
  ack.attempt = grant.attempt;
  ack.highest_contiguous_index = 1;
  data.send(ack);
  SMF_CHECK_EQ(data.expect<smf::DataChunk>().chunk_index, 2U);
}

SMF_TEST(contract_endpoint, only_the_source_of_the_grant_delivers) {
  Stage stage("contract-impostor", "destination");
  const Identity source = Identity::fresh("source");
  const auto grant = ScriptedCoordinator::grant(some_object(), source, Identity::of(*stage.agent));
  smf::TcpListener listener = need(smf::TcpListener::bind(contract::loopback()));
  const smf::SocketAddress address = listener.address();
  SMF_CHECK_EQ(stage.coordinator.give(grant), ReasonCode::OK);
  stage.coordinator.order(grant);
  (void)stage.coordinator.link().expect<smf::TopologyRequest>();
  stage.coordinator.locate(source, &address);
  Link data(need(listener.accept(5000)));
  data.welcome(Identity::fresh("source", 2));  // another process took the address
  SMF_CHECK_EQ(stage.coordinator.link().expect<smf::AttemptResult>().code, ReasonCode::STALE_INCARNATION);
}

SMF_TEST(contract_endpoint, a_published_version_keeps_its_content) {
  Stage stage("contract-publish", "source");
  const smf::Bytes first = smftest::pattern_bytes(1, 2U * kChunk);
  const auto object = stage.hold(first);
  SMF_CHECK_CODE(stage.agent->publish_bytes(smf::StateKind::KV, "contract/held", smf::StateGeneration(1),
                                            smf::as_bytes(smftest::pattern_bytes(2, 2U * kChunk)), "case", true),
                 ReasonCode::COMMIT_ALREADY_EXISTS);
  const auto digest = stage.agent->object_store().digest_object(object.object_id, object.generation);
  SMF_CHECK_OK(digest);
  SMF_CHECK(digest.value() == object.content_digest);
  // A supervisor starts the endpoint again with the same publication.
  SMF_CHECK_OK(stage.agent->publish_bytes(smf::StateKind::KV, "contract/held", smf::StateGeneration(1),
                                          smf::as_bytes(first), "case", true));
}

SMF_TEST(contract_endpoint, a_damaged_epoch_is_not_the_first_one) {
  smftest::TempDir dir("contract-epoch");
  smftest::write_file(dir.path() / "incarnation.epoch", smf::as_bytes(std::string_view("7x")));
  const auto config = contract::agent_config(contract::loopback(), "restarted", dir.path());
  SMF_CHECK_CODE(smf::EndpointAgent::start(config), ReasonCode::STORE_CORRUPT);
}
