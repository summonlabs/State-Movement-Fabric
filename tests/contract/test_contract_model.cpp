// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// Contract cases of descriptors, movement records and frames.

#include <string>

#include "smf/framing.hpp"
#include "smf/movement.hpp"
#include "smf_fixture.hpp"
#include "smf_test.hpp"

using smf::MovementDecision;
using smf::MovementState;
using smf::ProvenanceEventKind;
using smf::ReasonCode;

namespace {

[[nodiscard]] smf::MovementRecord planned() {
  return smftest::make_record(smftest::make_descriptor(smf::StateKind::KV, "contract/model", 1, 8192, 4096),
                              "source", "destination");
}

}  // namespace

SMF_TEST(contract_model, a_chunk_size_of_zero_is_refused) {
  const auto descriptor = smf::StateObjectDescriptor::create(
      smf::StateKind::KV, "contract/zero", smf::StateGeneration(1), smf::sha256(std::string_view("x")), 1000, 0,
      smf::kEpoch2026, "case");
  SMF_CHECK(!descriptor.ok());
}

SMF_TEST(contract_model, a_full_history_does_not_stop_a_movement) {
  smf::MovementRecord record = planned();
  record.provenance.set_bound(4);
  for (const MovementState next :
       {MovementState::AUTHORIZED, MovementState::TRANSFERRING, MovementState::BYTES_ARRIVED,
        MovementState::TRANSFERRING, MovementState::BYTES_ARRIVED, MovementState::VERIFIED}) {
    SMF_CHECK_OK(smf::apply_transition(record, next, MovementDecision::allow(ReasonCode::OK, "step"),
                                       ProvenanceEventKind::PROGRESS, smf::kEpoch2026));
  }
  SMF_CHECK_OK(smf::apply_transition(record, MovementState::COMMITTED,
                                     MovementDecision::allow(ReasonCode::OK, "done"),
                                     ProvenanceEventKind::COMMITTED, smf::kEpoch2026));
  SMF_CHECK_EQ(record.state, MovementState::COMMITTED);
  SMF_CHECK(record.provenance.size() <= record.provenance.bound());
  SMF_CHECK_EQ(record.provenance.events().back().kind, ProvenanceEventKind::COMMITTED);
}

SMF_TEST(contract_model, a_long_detail_does_not_stop_a_movement) {
  smf::MovementRecord record = planned();
  SMF_CHECK_OK(smf::apply_transition(record, MovementState::FAILED,
                                     MovementDecision::deny(ReasonCode::IO_ERROR, std::string(5000, 'x')),
                                     ProvenanceEventKind::FAILED, smf::kEpoch2026));
  SMF_CHECK_OK(record.validate());
  SMF_CHECK_EQ(record.provenance.events().back().kind, ProvenanceEventKind::FAILED);
}

SMF_TEST(contract_model, a_keyed_session_accepts_no_unauthenticated_hello) {
  const smf::Digest key = smf::sha256(std::string_view("session key"));
  smf::FrameCodec forger;  // knows no key
  const smf::Bytes frame = forger.encode(smf::MessageType::HELLO, 0, {}, 1U << 20).value();
  const auto header =
      smf::decode_frame_header(smf::ByteView(frame.data(), smf::kFrameHeaderBytes), 1U << 20);
  SMF_CHECK_OK(header);
  smf::FrameCodec receiver;
  receiver.set_session_key(key.view());
  SMF_CHECK(!receiver.verify(header.value(), {}, 1U << 20).ok());
  SMF_CHECK_EQ(receiver.next_expected_sequence(), std::uint64_t{1});
}
