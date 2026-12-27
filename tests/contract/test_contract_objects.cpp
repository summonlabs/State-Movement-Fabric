// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// Contract cases of staging, promotion and commit markers.

#include <memory>
#include <string>

#include "smf/object_store.hpp"
#include "smf_fixture.hpp"
#include "smf_test.hpp"

using smf::ReasonCode;
using smf::StagingWriter;

namespace {

constexpr std::uint64_t kChunk = 4096;

[[nodiscard]] smf::StateObjectDescriptor descriptor_of(const smf::Bytes& contents) {
  return smf::StateObjectDescriptor::create(smf::StateKind::KV, "contract/object", smf::StateGeneration(1),
                                            smf::sha256(smf::as_bytes(contents)), contents.size(), kChunk,
                                            smf::kEpoch2026, "case")
      .value();
}

struct Store {
  explicit Store(const std::string& label, std::uint64_t max_object_bytes = 1U << 30) : dir(label) {
    smf::ObjectStoreOptions options;
    options.root = dir.path();
    options.sync_on_write = false;
    options.max_object_bytes = max_object_bytes;
    objects = smf::ObjectStore::open(options).value();
  }
  [[nodiscard]] smf::Result<StagingWriter> begin(const smf::MovementId& id,
                                                 const smf::StateObjectDescriptor& object) const {
    smf::IdIssuer issuer;
    return StagingWriter::begin(*objects, id, smf::MovementGeneration(1), issuer.new_attempt_id(), object);
  }
  static void append(StagingWriter& writer, const smf::StateObjectDescriptor& object, const smf::Bytes& contents,
                     std::uint32_t index) {
    const std::uint64_t offset = object.chunk_offset(index).value();
    const std::uint64_t length = object.chunk_length(index).value();
    const smf::ByteView payload(contents.data() + offset, static_cast<std::size_t>(length));
    SMF_CHECK_OK(writer.append(index, offset, payload,
                                 smf::compute_chunk_digest(object.object_id, object.generation, index, offset,
                                                           length, payload)));
  }
  [[nodiscard]] smf::Status promote(const smf::MovementId& id, const smf::Bytes& contents) const {
    const smf::StateObjectDescriptor object = descriptor_of(contents);
    auto writer = begin(id, object);
    if (!writer.ok()) return writer.status();
    for (std::uint32_t index = 0; index < object.chunk_count; ++index) {
      append(writer.value(), object, contents, index);
    }
    const auto digest = writer.value().finish();
    return digest.ok() ? writer.value().promote() : digest.status();
  }
  smftest::TempDir dir;
  std::unique_ptr<smf::ObjectStore> objects;
};

}  // namespace

SMF_TEST(contract_objects, a_damaged_prefix_is_discarded_and_the_transfer_starts_clean) {
  Store store("contract-prefix");
  const smf::Bytes contents = smftest::pattern_bytes(1, 3U * kChunk);
  const smf::StateObjectDescriptor object = descriptor_of(contents);
  const smf::MovementId id = smf::IdIssuer().new_movement_id();
  {
    auto writer = store.begin(id, object);
    SMF_CHECK_OK(writer);
    Store::append(writer.value(), object, contents, 0);
    Store::append(writer.value(), object, contents, 1);
  }
  smftest::truncate_file(store.objects->staging_data_path(id), kChunk + 100);
  auto again = store.begin(id, object);
  SMF_CHECK_OK(again);
  SMF_CHECK_EQ(again.value().resume_from_chunk(), 0U);
  for (std::uint32_t index = 0; index < 3; ++index) Store::append(again.value(), object, contents, index);
  const auto digest = again.value().finish();
  SMF_CHECK_OK(digest);
  SMF_CHECK(digest.value() == object.content_digest);
}

SMF_TEST(contract_objects, committed_bytes_are_never_replaced) {
  Store store("contract-committed");
  const smf::Bytes first = smftest::pattern_bytes(1, 2U * kChunk);
  const smf::Bytes other = smftest::pattern_bytes(2, 2U * kChunk);
  const smf::StateObjectDescriptor object = descriptor_of(first);
  smf::IdIssuer issuer;
  const smf::MovementId id = issuer.new_movement_id();
  SMF_CHECK_OK(store.promote(id, first));
  smf::CommitMarker marker;
  marker.movement_id = id;
  marker.movement_generation = smf::MovementGeneration(1);
  marker.object = object;
  marker.source = smf::EndpointId::parse("source").value();
  marker.destination = smf::EndpointId::parse("destination").value();
  marker.destination_incarnation =
      smf::DestinationIncarnation(marker.destination, issuer.new_boot_id(), smf::IncarnationEpoch(1));
  marker.content_digest = object.content_digest;
  marker.stored_bytes = object.total_bytes;
  marker.stored_chunks = object.chunk_count;
  marker.committed_unix_millis = smf::kEpoch2026;
  marker.seal();
  SMF_CHECK_OK(store.objects->write_commit_marker(marker));

  SMF_CHECK_CODE(store.promote(issuer.new_movement_id(), other), ReasonCode::COMMIT_ALREADY_EXISTS);
  const auto digest = store.objects->digest_object(object.object_id, object.generation);
  SMF_CHECK_OK(digest);
  SMF_CHECK(digest.value() == object.content_digest);
  // The same content once more changes nothing and leaves nothing behind.
  const smf::MovementId repeated = issuer.new_movement_id();
  SMF_CHECK_OK(store.promote(repeated, first));
  SMF_CHECK(!store.objects->staging_present(repeated));
}

SMF_TEST(contract_objects, an_object_beyond_the_bound_is_not_staged) {
  Store store("contract-size", 2U * kChunk);
  const smf::Bytes contents = smftest::pattern_bytes(1, 3U * kChunk);
  SMF_CHECK_CODE(store.begin(smf::IdIssuer().new_movement_id(), descriptor_of(contents)),
                 ReasonCode::POLICY_VIOLATION);
}
