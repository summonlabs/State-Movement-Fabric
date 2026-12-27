// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// What the contract cases share: a coordinator with real endpoints, and both
// ends of the protocol as scripts, for peers that behave as a case needs them.

#ifndef SMF_TEST_CONTRACT_FABRIC_HPP
#define SMF_TEST_CONTRACT_FABRIC_HPP

#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>

#include "smf/coordinator.hpp"
#include "smf/endpoint_agent.hpp"
#include "smf/session.hpp"
#include "smf/transport.hpp"
#include "smf/wire.hpp"
#include "smf_fixture.hpp"
#include "smf_test.hpp"

namespace contract {

using smf::MovementState;
using smf::ReasonCode;

inline constexpr std::uint64_t kChunk = 4096;

[[nodiscard]] inline const smf::Bytes& secret() {
  static const smf::Bytes value =
      smf::parse_shared_secret("c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf").value();
  return value;
}

inline void need(const smf::Status& status) {
  if (!status.ok()) throw std::runtime_error(status.to_string());
}
template <class T>
[[nodiscard]] T need(smf::Result<T> result) {
  need(result.status());
  return std::move(result).value();
}

[[nodiscard]] inline smf::EndpointId named(const std::string& text) {
  return smf::EndpointId::parse(text).value();
}
[[nodiscard]] inline smf::SocketAddress loopback() { return smf::SocketAddress::parse("127.0.0.1:0").value(); }

/// One process of the fabric, as it introduces itself.
struct Identity {
  smf::EndpointId endpoint;
  smf::BootId boot;
  smf::IncarnationEpoch epoch;

  [[nodiscard]] static Identity fresh(const std::string& name, std::uint64_t epoch = 1) {
    smf::IdIssuer issuer;
    return Identity{named(name), issuer.new_boot_id(), smf::IncarnationEpoch(epoch)};
  }
  [[nodiscard]] static Identity of(const smf::EndpointAgent& agent) {
    return Identity{agent.endpoint_id(), agent.incarnation().boot(), agent.incarnation().epoch()};
  }
  [[nodiscard]] smf::PeerIdentity peer() const {
    smf::PeerIdentity out;
    out.endpoint = endpoint;
    out.boot = boot;
    out.epoch = epoch;
    out.role = smf::SessionRole::ENDPOINT;
    out.contract = std::string(smf::kPeerContract);
    out.capability_digest = smf::sha256(std::string_view("contract-case"));
    return out;
  }
  template <class Tag>
  [[nodiscard]] smf::Incarnation<Tag> as() const {
    return smf::Incarnation<Tag>(endpoint, boot, epoch);
  }
};

/// One end of an authenticated session. Heartbeats are answered on the way.
class Link {
 public:
  explicit Link(smf::TcpConnection connection) : stream_(std::move(connection), 5000, 4U << 20) {}

  void greet(const Identity& self) {
    smf::IdIssuer issuer;
    const smf::HelloRequest request =
        need(smf::make_hello_request(smf::as_bytes(secret()), self.peer(), issuer));
    smf::CanonicalEncoder encoder;
    request.encode(encoder);
    need(stream_.send(smf::MessageType::HELLO, encoder.view()));
    const auto response = need(smf::decode_message<smf::HelloResponse>(need(stream_.receive())));
    const smf::Digest key =
        need(smf::verify_hello_response(smf::as_bytes(secret()), request, response));
    stream_.codec().set_session_key(key.view());
  }
  void welcome(const Identity& self) {
    smf::IdIssuer issuer;
    const auto hello = need(smf::decode_message<smf::HelloRequest>(need(stream_.receive())));
    const smf::HelloResponse response = need(smf::accept_hello_request(
        smf::as_bytes(secret()), hello, self.peer(), issuer.new_session_id(), issuer));
    smf::CanonicalEncoder encoder;
    response.encode(encoder);
    need(stream_.send(smf::MessageType::HELLO_ACK, encoder.view()));
    const smf::Digest key =
        smf::derive_session_key(smf::as_bytes(secret()), hello.client_nonce, response.server_nonce);
    stream_.codec().set_session_key(key.view());
  }

  template <class Message>
  void send(const Message& message) {
    need(smf::send_message(stream_, message));
  }
  void beat(smf::MessageType type = smf::MessageType::HEARTBEAT) {
    const smf::CanonicalEncoder encoder("SMF-MSG-HEARTBEAT-v1");
    need(stream_.send(type, encoder.view()));
  }
  [[nodiscard]] smf::Frame next() {
    for (;;) {
      smf::Frame frame = need(stream_.receive());
      if (frame.header.type == smf::MessageType::HEARTBEAT_ACK) continue;
      if (frame.header.type != smf::MessageType::HEARTBEAT) return frame;
      beat(smf::MessageType::HEARTBEAT_ACK);
    }
  }
  template <class Message>
  [[nodiscard]] Message expect() {
    const smf::Frame frame = next();
    if (frame.header.type != smf::MessageTypeFor<Message>::value) {
      throw std::runtime_error(std::string("received ") + smf::to_string(frame.header.type) +
                               " in the place of " + smf::to_string(smf::MessageTypeFor<Message>::value));
    }
    return need(smf::decode_message<Message>(frame));
  }
  void hang_up() { (void)stream_.shutdown().ok(); }
  [[nodiscard]] smf::FrameStream& stream() { return stream_; }

 private:
  smf::FrameStream stream_;
};

[[nodiscard]] inline smf::EndpointAgentConfig agent_config(const smf::SocketAddress& coordinator,
                                                           const std::string& name,
                                                           const std::filesystem::path& root) {
  smf::EndpointAgentConfig config;
  config.endpoint_id = named(name);
  config.store_root = root;
  config.shared_secret = secret();
  config.coordinator_address = coordinator;
  config.io_budget_millis = 5000;
  config.policy.max_chunk_bytes = kChunk;
  config.sync_store = false;
  return config;
}

/// A coordinator with the endpoints of a case.
struct Fabric {
  using Adjust = std::function<void(smf::CoordinatorConfig&)>;
  explicit Fabric(const std::string& label, const Adjust& adjust = {}) : dir(label) {
    config.endpoint_id = named("coordinator");
    config.state_directory = dir.path() / "state";
    config.shared_secret = secret();
    config.io_budget_millis = 5000;
    config.sync_store = false;
    config.policy.max_attempts = 1;
    config.policy.max_chunk_bytes = kChunk;
    if (adjust) adjust(config);
    start();
  }
  void start() { coordinator = need(smf::Coordinator::start(config)); }

  [[nodiscard]] std::unique_ptr<smf::EndpointAgent> endpoint(
      const std::string& name, const std::function<void(smf::EndpointAgentConfig&)>& adjust = {}) {
    smf::EndpointAgentConfig wanted =
        agent_config(coordinator->endpoint_address(), name, dir.path() / name);
    if (adjust) adjust(wanted);
    auto agent = need(smf::EndpointAgent::start(wanted));
    need(agent->connect_to_coordinator());
    return agent;
  }
  [[nodiscard]] static smf::StateObjectDescriptor publish(smf::EndpointAgent& agent, const std::string& name,
                                                          std::uint64_t generation, const smf::Bytes& contents,
                                                          smf::StateKind kind = smf::StateKind::KV) {
    smf::StateObjectDescriptor object;
    need(agent.publish_bytes(kind, name, smf::StateGeneration(generation), smf::as_bytes(contents), "case",
                             true, &object));
    need(agent.announce(object));
    return object;
  }
  [[nodiscard]] smf::Result<smf::MovementAccepted> ask(const smf::StateObjectDescriptor& object,
                                                       const std::string& source,
                                                       const std::string& destination) const {
    smf::SubmitMovement request;
    request.object_id = object.object_id;
    request.object_generation = object.generation;
    request.source = named(source);
    request.destination = named(destination);
    return coordinator->submit(request);
  }
  [[nodiscard]] smf::MovementId submit(const smf::StateObjectDescriptor& object, const std::string& source,
                                       const std::string& destination) const {
    return need(ask(object, source, destination)).movement_id;
  }
  [[nodiscard]] smf::MovementRecord conclude(const smf::MovementId& id) const {
    coordinator->wait_for_idle();
    return need(coordinator->query(id));
  }

  smftest::TempDir dir;
  smf::CoordinatorConfig config;
  std::unique_ptr<smf::Coordinator> coordinator;
};

/// An endpoint of a real coordinator that does what the case says.
class ScriptedEndpoint {
 public:
  ScriptedEndpoint(const smf::Coordinator& coordinator, Identity self)
      : self_(std::move(self)),
        link_(need(smf::TcpConnection::connect(coordinator.endpoint_address(), 5000))) {
    link_.greet(self_);
  }
  void enroll(const Identity& as) {
    smf::RegisterRequest request;
    request.identity.endpoint = as.endpoint;
    request.identity.boot = as.boot;
    request.identity.epoch = as.epoch;
    request.identity.contract = std::string(smf::kPeerContract);
    request.identity.capability_digest = smf::sha256(std::string_view("contract-case"));
    request.service_address = smf::SocketAddress::parse("127.0.0.1:1").value();
    request.data_address = smf::SocketAddress::parse("127.0.0.1:2").value();
    request.inventory_digest = smf::sha256(std::string_view("empty"));
    link_.send(request);
    (void)link_.expect<smf::RegisterAck>();
  }
  void enroll() { enroll(self_); }
  [[nodiscard]] ReasonCode announce(const smf::StateObjectDescriptor& announced) {
    smf::AnnounceObject message;
    message.descriptor = announced;
    link_.send(message);
    return link_.expect<smf::AnnounceAck>().code;
  }
  /// Accepts grants, answers cancellations and verification, until this arrives.
  template <class Message>
  [[nodiscard]] Message serve_until() {
    for (;;) {
      const smf::Frame frame = link_.next();
      if (frame.header.type == smf::MessageTypeFor<Message>::value) {
        return need(smf::decode_message<Message>(frame));
      }
      if (frame.header.type == smf::MessageType::GRANT_TRANSFER) {
        smf::GrantAck ack;
        ack.nonce = smf::Digest(need(smf::decode_message<smf::GrantTransfer>(frame)).grant.grant_nonce.bytes());
        link_.send(ack);
      } else if (frame.header.type == smf::MessageType::CANCEL) {
        const auto cancel = need(smf::decode_message<smf::CancelRequest>(frame));
        smf::CancelAck ack;
        ack.movement_id = cancel.movement_id;
        ack.movement_generation = cancel.movement_generation;
        link_.send(ack);
      } else if (frame.header.type == smf::MessageType::VERIFY_REQUEST) {
        verify(need(smf::decode_message<smf::VerifyRequest>(frame)));
      }
    }
  }
  [[nodiscard]] static smf::AttemptResult result_for(const smf::ExecuteMovement& order, MovementState state) {
    smf::AttemptResult result;
    result.movement_id = order.movement_id;
    result.movement_generation = order.movement_generation;
    result.attempt = order.attempt;
    result.state = state;
    return result;
  }
  void report_arrival(const smf::ExecuteMovement& order) {
    smf::AttemptResult result = result_for(order, MovementState::BYTES_ARRIVED);
    result.verified_digest = object.content_digest;
    result.bytes = object.total_bytes;
    result.chunks = object.chunk_count;
    link_.send(result);
  }
  [[nodiscard]] Link& link() { return link_; }

  smf::StateObjectDescriptor object;  ///< what it claims to have received
  smf::Bytes contents;

 private:
  void verify(const smf::VerifyRequest& request) {
    smf::VerifyResponse response;
    response.movement_id = request.movement_id;
    response.object_id = request.object_id;
    response.object_generation = request.object_generation;
    response.stored_bytes = object.total_bytes;
    if (request.full_digest_requested) {
      response.stored_digest = object.content_digest;
    } else {
      const std::uint64_t offset = need(object.chunk_offset(request.chunk_index));
      const std::uint64_t length = need(object.chunk_length(request.chunk_index));
      response.chunk_index = request.chunk_index;
      response.chunk_payload.assign(contents.begin() + static_cast<std::ptrdiff_t>(offset),
                                    contents.begin() + static_cast<std::ptrdiff_t>(offset + length));
      response.chunk_digest =
          smf::compute_chunk_digest(object.object_id, object.generation, request.chunk_index, offset, length,
                                    smf::as_bytes(response.chunk_payload));
    }
    link_.send(response);
  }

  Identity self_;
  Link link_;
};

/// The coordinator of a real endpoint, spoken by the case.
class ScriptedCoordinator {
 public:
  ScriptedCoordinator() : listener_(need(smf::TcpListener::bind(loopback()))) {}

  [[nodiscard]] smf::SocketAddress address() const { return listener_.address(); }

  void admit(smf::EndpointAgent& agent, std::uint32_t window = 8) {
    smf::Status connected;
    {
      std::thread caller([&]() { connected = agent.connect_to_coordinator(); });
      struct Join {
        std::thread& thread;
        ~Join() { thread.join(); }
      } join{caller};
      link_ = std::make_unique<Link>(need(listener_.accept(5000)));
      link_->welcome(self_);
      (void)link_->expect<smf::RegisterRequest>();
      smf::RegisterAck ack;
      ack.topology_generation = smf::TopologyGeneration(1);
      ack.policy_generation = smf::PolicyGeneration(1);
      ack.coordinator = self_.as<smf::EndpointIncarnationTag>();
      ack.policy_digest = smf::sha256(std::string_view("policy"));
      ack.max_inflight_chunks = window;
      ack.max_chunk_bytes = kChunk;
      ack.max_object_bytes = 1U << 30;
      ack.io_budget_millis = 5000;
      ack.transfer_budget_millis = 60000;
      link_->send(ack);
    }
    need(connected);
  }
  [[nodiscard]] static smf::TransferGrant grant(const smf::StateObjectDescriptor& object,
                                                const Identity& source, const Identity& destination) {
    smf::IdIssuer issuer;
    smf::TransferGrant out;
    out.movement_id = issuer.new_movement_id();
    out.movement_generation = smf::MovementGeneration(2);
    out.attempt = issuer.new_attempt_id();
    out.object = object;
    out.source = source.endpoint;
    out.source_incarnation = source.as<smf::SourceIncarnationTag>();
    out.destination = destination.endpoint;
    out.destination_incarnation = destination.as<smf::DestinationIncarnationTag>();
    out.policy_generation = smf::PolicyGeneration(1);
    out.grant_nonce = issuer.new_nonce();
    out.max_bytes = object.total_bytes;
    out.max_chunks = object.chunk_count;
    out.issued_unix_millis = smf::system_clock().unix_millis();
    need(out.sign(smf::as_bytes(secret())));
    return out;
  }
  [[nodiscard]] ReasonCode give(const smf::TransferGrant& grant) {
    link_->send(smf::GrantTransfer{grant});
    return link_->expect<smf::GrantAck>().code;
  }
  void order(const smf::TransferGrant& grant) {
    smf::ExecuteMovement message;
    message.movement_id = grant.movement_id;
    message.movement_generation = grant.movement_generation;
    message.attempt = grant.attempt;
    message.nonce = smf::Digest(grant.grant_nonce.bytes());
    message.source = grant.source;
    link_->send(message);
  }
  /// Answers where the source is. Without an address it is not listed at all.
  void locate(const Identity& source, const smf::SocketAddress* data) {
    smf::TopologyReport report;
    report.topology_generation = smf::TopologyGeneration(1);
    report.coordinator = self_.as<smf::EndpointIncarnationTag>();
    if (data != nullptr) {
      smf::EndpointRegistration entry;
      entry.endpoint = source.endpoint;
      entry.incarnation = source.as<smf::EndpointIncarnationTag>();
      entry.service_address = smf::SocketAddress::parse("127.0.0.1:1").value();
      entry.data_address = *data;
      entry.contract = std::string(smf::kPeerContract);
      entry.capability_digest = smf::sha256(std::string_view("contract-case"));
      entry.live = true;
      report.endpoints.push_back(entry);
    }
    link_->send(report);
  }
  [[nodiscard]] Link& link() { return *link_; }

 private:
  smf::TcpListener listener_;
  Identity self_ = Identity::fresh("coordinator");
  std::unique_ptr<Link> link_;
};

}  // namespace contract

#endif  // SMF_TEST_CONTRACT_FABRIC_HPP
