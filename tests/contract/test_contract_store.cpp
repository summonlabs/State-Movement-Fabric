// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.
//
// Contract cases of the movement log and of the files below it.

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "file_utils.hpp"
#include "smf/movement_store.hpp"
#include "smf_fixture.hpp"
#include "smf_test.hpp"

using smf::MovementRecord;
using smf::MovementState;
using smf::MovementStore;
using smf::ReasonCode;

namespace {

constexpr std::uint64_t kBound = 64U << 10;

[[nodiscard]] smf::MovementStoreOptions bounded(const std::filesystem::path& directory) {
  smf::MovementStoreOptions options;
  options.directory = directory;
  options.max_store_bytes = kBound;
  options.sync_on_write = false;
  return options;
}

[[nodiscard]] MovementRecord movement(bool finished) {
  MovementRecord record = smftest::make_record(
      smftest::make_descriptor(smf::StateKind::KV, "contract/store", 1, 8192, 4096), "source", "destination");
  if (finished) {
    const smf::Status ended = smf::apply_transition(
        record, MovementState::FAILED, smf::MovementDecision::deny(ReasonCode::IO_ERROR, "case"),
        smf::ProvenanceEventKind::FAILED, smf::kEpoch2026);
    if (!ended.ok()) smftest::fail(__FILE__, __LINE__, ended.to_string());
  }
  return record;
}

}  // namespace

SMF_TEST(contract_store, the_log_of_one_movement_stays_inside_its_bound) {
  smftest::TempDir dir("contract-bound");
  const MovementRecord record = movement(false);
  std::filesystem::path log;
  {
    auto store = MovementStore::open(bounded(dir.path()));
    SMF_CHECK_OK(store);
    log = store.value()->path();
    for (int step = 0; step < 1000; ++step) SMF_CHECK_OK(store.value()->put(record));
  }
  SMF_CHECK(smftest::file_size(log) <= kBound);
  auto again = MovementStore::open(bounded(dir.path()));
  SMF_CHECK_OK(again);
  SMF_CHECK_OK(again.value()->get(record.id));
}

SMF_TEST(contract_store, finished_movements_make_room_for_new_ones) {
  smftest::TempDir dir("contract-room");
  auto store = MovementStore::open(bounded(dir.path()));
  SMF_CHECK_OK(store);
  const MovementRecord active = movement(false);
  SMF_CHECK_OK(store.value()->put(active));
  std::vector<MovementRecord> finished;
  for (int index = 0; index < 500; ++index) {
    finished.push_back(movement(true));
    SMF_CHECK_OK(store.value()->put(finished.back()));
  }
  SMF_CHECK(store.value()->stats().bytes_on_disk <= kBound);
  SMF_CHECK(store.value()->contains(active.id));
  SMF_CHECK(store.value()->contains(finished.back().id));
  SMF_CHECK(!store.value()->contains(finished.front().id));
}

SMF_TEST(contract_store, a_movement_under_way_is_never_dropped) {
  smftest::TempDir dir("contract-active");
  auto store = MovementStore::open(bounded(dir.path()));
  SMF_CHECK_OK(store);
  std::vector<MovementRecord> accepted;
  smf::Status last;
  while (last.ok() && accepted.size() < 1000) {
    const MovementRecord record = movement(false);
    last = store.value()->put(record);
    if (last.ok()) accepted.push_back(record);
  }
  SMF_CHECK_EQ(last.code(), ReasonCode::STORE_OVERSIZED);
  for (const MovementRecord& record : accepted) SMF_CHECK(store.value()->contains(record.id));
}

SMF_TEST(contract_store, a_failed_compaction_leaves_a_working_store) {
  smftest::TempDir dir("contract-compact");
  smf::MovementStoreOptions options = bounded(dir.path());
  auto store = MovementStore::open(options);
  SMF_CHECK_OK(store);
  SMF_CHECK_OK(store.value()->put(movement(true)));
  const std::filesystem::path log = store.value()->path();
  // Windows replaces no file that is read-only. Elsewhere this one succeeds.
  const auto writable = std::filesystem::status(log).permissions();
  std::filesystem::permissions(log, std::filesystem::perms::owner_read);
  (void)store.value()->compact().ok();
  std::filesystem::permissions(log, writable);
  const MovementRecord after = movement(true);
  SMF_CHECK_OK(store.value()->put(after));
  store = smf::Status(ReasonCode::NOT_FOUND, "closed");
  auto again = MovementStore::open(options);
  SMF_CHECK_OK(again);
  SMF_CHECK_EQ(again.value()->size(), std::size_t{2});
  SMF_CHECK(again.value()->contains(after.id));
}

SMF_TEST(contract_store, a_directory_can_have_any_name) {
  smftest::TempDir dir("contract-name");
  const smf::MovementStoreOptions options =
      bounded(dir.path() / std::filesystem::path(u8"\u017Bagle-\u6A5F\u68B0"));
  auto store = MovementStore::open(options);
  SMF_CHECK_OK(store);
  SMF_CHECK_OK(store.value()->put(movement(true)));
  SMF_CHECK_OK(store.value()->compact());
  SMF_CHECK_EQ(store.value()->size(), std::size_t{1});
}

SMF_TEST(contract_store, a_position_beyond_four_gibibytes_is_not_the_beginning) {
  smftest::TempDir dir("contract-seek");
  const smf::Bytes contents = smftest::pattern_bytes(7, 4096);
  smftest::write_file(dir.path() / "small", smf::as_bytes(contents));
  smf::FileHandle file;
  SMF_CHECK_OK(file.open(dir.path() / "small", false));
  SMF_CHECK_OK(file.seek((std::uint64_t{4} << 30U) + 16U));
  smf::Bytes buffer(64);
  const auto read = file.read(smf::ByteSpan(buffer.data(), buffer.size()));
  SMF_CHECK_OK(read);
  SMF_CHECK_EQ(read.value(), std::size_t{0});
}
