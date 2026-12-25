// Federation Observatory - Apache License 2.0 - Copyright 2026 Summon Software Labs.
//
// Publisher authority, sequence handling, generation fencing, immutable snapshots and
// recovery semantics.

#include <filesystem>
#include <string>
#include <vector>

#include "federation_observatory/process.hpp"
#include "federation_observatory/state_store.hpp"
#include "fixture.hpp"
#include "harness.hpp"

using namespace fo;

namespace {

fo::FederationRecord basic_federation(const fo::FederationId& id) {
  fo::FederationRecord federation;
  federation.id = id;
  federation.generation = fo::FederationGeneration{1};
  federation.coordinator_epoch = fo::CoordinatorEpoch{1};
  return federation;
}

fo::SiteRecord basic_site(const fo::SiteId& id, const fo::FederationId& federation) {
  fo::SiteRecord site;
  site.id = id;
  site.generation = fo::SiteGeneration{1};
  site.federation = federation;
  return site;
}

fo::ClusterRecord basic_cluster(const fo::ClusterId& id, const fo::SiteId& site,
                                const fo::FederationId& federation) {
  fo::ClusterRecord cluster;
  cluster.id = id;
  cluster.generation = fo::ClusterGeneration{1};
  cluster.epoch = fo::ClusterEpoch{1};
  cluster.federation = federation;
  cluster.site = site;
  return cluster;
}

}  // namespace

FO_TEST(observatory, unregistered_publisher_boot_identity_is_refused) {
  fo::FederationObservatory observatory;
  fixture::Publisher publisher;
  const fo::Result<fo::IngestResult> result =
      observatory.register_federation(publisher.next(), basic_federation(publisher.federation));
  FO_CHECK(!result.ok());
  FO_CHECK(result.error().code() == fo::ErrorCode::StaleBoot);
}

FO_TEST(observatory, context_validation_rejects_malformed_publications) {
  fo::FederationObservatory observatory;
  fixture::Publisher publisher;
  FO_REQUIRE(observatory.register_publisher(publisher.next()).ok());

  fo::PublicationContext no_publisher = publisher.next();
  no_publisher.publisher = fo::PublisherId{};
  FO_CHECK(!observatory.register_federation(no_publisher, basic_federation(publisher.federation)).ok());

  fo::PublicationContext no_boot = publisher.next();
  no_boot.boot = fo::BootGeneration{};
  FO_CHECK(!observatory.register_federation(no_boot, basic_federation(publisher.federation)).ok());

  fo::PublicationContext zero_sequence = publisher.next();
  zero_sequence.sequence = fo::Sequence{};
  FO_CHECK(!observatory.register_federation(zero_sequence, basic_federation(publisher.federation)).ok());
}

FO_TEST(observatory, duplicate_publication_is_suppressed_and_conflicting_duplicate_is_refused) {
  fo::FederationObservatory observatory;
  fixture::Publisher publisher;
  FO_REQUIRE(observatory.register_publisher(publisher.next()).ok());
  fo::FederationRecord federation = basic_federation(publisher.federation);
  const fo::Result<fo::IngestResult> first =
      observatory.register_federation(publisher.next(), federation);
  FO_REQUIRE(first.ok());
  FO_CHECK(first.value().disposition == fo::IngestDisposition::Applied);

  const fo::Result<fo::IngestResult> duplicate =
      observatory.register_federation(publisher.repeat(), federation);
  FO_REQUIRE(duplicate.ok());
  FO_CHECK(duplicate.value().disposition == fo::IngestDisposition::Duplicate);

  // Re-using an accepted sequence number for different content is a protocol violation:
  // the observation cannot be ordered, so it is refused rather than applied.
  fo::FederationRecord changed = federation;
  changed.display_name = "changed without a generation bump";
  const fo::Result<fo::IngestResult> conflict =
      observatory.register_federation(publisher.repeat(), changed);
  FO_CHECK(!conflict.ok());
  FO_CHECK(conflict.error().code() == fo::ErrorCode::Conflict);
}

FO_TEST(observatory, sequence_regression_is_refused_and_gaps_are_reported) {
  fo::FederationObservatory observatory;
  fixture::Publisher publisher;
  FO_REQUIRE(observatory.register_publisher(publisher.next()).ok());
  FO_REQUIRE(observatory.register_federation(publisher.next(), basic_federation(publisher.federation)).ok());

  // Jump forward: the gap must be reported rather than hidden.
  fo::PublicationContext jumped = publisher.next();
  jumped.sequence = fo::Sequence{jumped.sequence.value() + 4};
  publisher.sequence = jumped.sequence;
  const fo::Result<fo::IngestResult> gapped =
      observatory.register_site(jumped, basic_site(fo::SiteId::unchecked("site-1"), publisher.federation));
  FO_REQUIRE(gapped.ok());
  FO_CHECK_EQ(gapped.value().sequence_gap, 4u);
  FO_CHECK_EQ(observatory.stats().sequence_gaps_observed, 1u);

  fo::PublicationContext old = publisher.next();
  old.sequence = fo::Sequence{1};
  const fo::Result<fo::IngestResult> regressed =
      observatory.register_site(old, basic_site(fo::SiteId::unchecked("site-2"), publisher.federation));
  FO_CHECK(!regressed.ok());
  FO_CHECK(regressed.error().code() == fo::ErrorCode::SequenceRegression);
}

FO_TEST(observatory, stale_epoch_traffic_is_refused) {
  fo::FederationObservatory observatory;
  fixture::Publisher publisher;
  FO_REQUIRE(observatory.register_publisher(publisher.next()).ok());
  fo::PublicationContext stale = publisher.next();
  stale.coordinator_epoch = fo::CoordinatorEpoch{99};
  const fo::Result<fo::IngestResult> result =
      observatory.register_federation(stale, basic_federation(publisher.federation));
  FO_CHECK(!result.ok());
  FO_CHECK(result.error().code() == fo::ErrorCode::StaleEpoch);
}

FO_TEST(observatory, fenced_publisher_can_never_publish_again) {
  fo::FederationObservatory observatory;
  fixture::Publisher publisher;
  FO_REQUIRE(observatory.register_publisher(publisher.next()).ok());
  FO_REQUIRE(observatory.register_federation(publisher.next(), basic_federation(publisher.federation)).ok());
  FO_REQUIRE(observatory.fence_publisher(publisher.id, publisher.boot, "test fence").ok());

  const fo::Result<fo::IngestResult> refused =
      observatory.register_site(publisher.next(),
                                basic_site(fo::SiteId::unchecked("site-1"), publisher.federation));
  FO_CHECK(!refused.ok());
  FO_CHECK(refused.error().code() == fo::ErrorCode::FencedPublisher);
  FO_CHECK(!observatory.publisher_is_live(publisher.id, publisher.boot));

  // Re-registering the same boot identity is refused as well.
  fo::PublicationContext again = publisher.next();
  const fo::Result<fo::IngestResult> reregister = observatory.register_publisher(again);
  FO_CHECK(!reregister.ok());
  FO_CHECK(reregister.error().code() == fo::ErrorCode::FencedPublisher);
}

FO_TEST(observatory, fresh_boot_identity_is_accepted_after_a_fence) {
  fo::FederationObservatory observatory;
  fixture::Publisher publisher;
  FO_REQUIRE(observatory.register_publisher(publisher.next()).ok());
  FO_REQUIRE(observatory.fence_publisher(publisher.id, publisher.boot, "first boot died").ok());

  fixture::Publisher replacement;
  replacement.id = publisher.id;
  replacement.boot = fo::BootGeneration{2};
  replacement.federation = publisher.federation;
  FO_REQUIRE(observatory.register_publisher(replacement.next()).ok());
  FO_CHECK(observatory.publisher_is_live(replacement.id, replacement.boot));
  FO_REQUIRE(observatory.register_federation(replacement.next(),
                                             basic_federation(replacement.federation))
                 .ok());
}

FO_TEST(observatory, stale_cluster_generation_cannot_receive_current_evidence) {
  fo::FederationObservatory observatory;
  fixture::Publisher publisher;
  FO_REQUIRE(observatory.register_publisher(publisher.next()).ok());
  FO_REQUIRE(observatory.register_federation(publisher.next(), basic_federation(publisher.federation)).ok());
  const fo::SiteId site = fo::SiteId::unchecked("site-1");
  FO_REQUIRE(observatory.register_site(publisher.next(), basic_site(site, publisher.federation)).ok());
  fo::AcceleratorClassRecord accelerator_class;
  accelerator_class.id = fo::AcceleratorClassId::unchecked("accel-1");
  accelerator_class.capability_generation = fo::AcceleratorCapabilityGeneration{1};
  FO_REQUIRE(observatory.register_accelerator_class(publisher.next(), accelerator_class).ok());
  const fo::ClusterId cluster = fo::ClusterId::unchecked("cluster-1");
  fo::ClusterRecord record = basic_cluster(cluster, site, publisher.federation);
  record.generation = fo::ClusterGeneration{2};
  FO_REQUIRE(observatory.register_cluster(publisher.next(), record).ok());

  std::vector<fo::CapacityPool> pools;
  fo::CapacityPool pool;
  pool.pool_id = fo::ResourcePoolId::unchecked("pool-1");
  pool.kind = fo::ResourceKind::Accelerator;
  pool.accelerator_class = fo::AcceleratorClassId::unchecked("accel-1");
  pool.ledger = FO_UNWRAP(fo::CapacityLedger::from_components(4, 0, 0, 0, 0, 0));
  pools.push_back(pool);
  const fo::Result<fo::IngestResult> stale = observatory.publish_capacity(
      publisher.next(), cluster, fo::ClusterGeneration{1}, fo::CapacityGeneration{1},
      std::move(pools));
  FO_CHECK(!stale.ok());
  FO_CHECK(stale.error().code() == fo::ErrorCode::StaleGeneration);
}

FO_TEST(observatory, advancing_a_cluster_generation_clears_dynamic_evidence) {
  fo::FederationObservatory observatory;
  fixture::Publisher publisher;
  FO_REQUIRE(observatory.register_publisher(publisher.next()).ok());
  FO_REQUIRE(observatory.register_federation(publisher.next(), basic_federation(publisher.federation)).ok());
  const fo::SiteId site = fo::SiteId::unchecked("site-1");
  FO_REQUIRE(observatory.register_site(publisher.next(), basic_site(site, publisher.federation)).ok());
  const fo::ClusterId cluster = fo::ClusterId::unchecked("cluster-1");
  fo::AcceleratorClassRecord accelerator_class;
  accelerator_class.id = fo::AcceleratorClassId::unchecked("accel-1");
  accelerator_class.capability_generation = fo::AcceleratorCapabilityGeneration{1};
  FO_REQUIRE(observatory.register_accelerator_class(publisher.next(), accelerator_class).ok());
  FO_REQUIRE(observatory.register_cluster(publisher.next(),
                                          basic_cluster(cluster, site, publisher.federation))
                 .ok());
  std::vector<fo::CapacityPool> pools;
  fo::CapacityPool pool;
  pool.pool_id = fo::ResourcePoolId::unchecked("pool-1");
  pool.kind = fo::ResourceKind::Accelerator;
  pool.accelerator_class = fo::AcceleratorClassId::unchecked("accel-1");
  pool.ledger = FO_UNWRAP(fo::CapacityLedger::from_components(4, 0, 0, 0, 0, 0));
  pools.push_back(pool);
  FO_REQUIRE(observatory.publish_capacity(publisher.next(), cluster, fo::ClusterGeneration{1},
                                          fo::CapacityGeneration{1}, std::move(pools))
                 .ok());
  // The snapshot handle must outlive every pointer taken from it; letting the temporary
  // shared_ptr die here would leave a dangling ClusterRecord.
  const fo::SnapshotHandle before_advance = observatory.snapshot();
  FO_REQUIRE(before_advance->find_cluster(cluster) != nullptr);
  FO_CHECK(before_advance->find_cluster(cluster)->capacity_pools.size() == 1);

  fo::ClusterRecord advanced = basic_cluster(cluster, site, publisher.federation);
  advanced.generation = fo::ClusterGeneration{2};
  advanced.epoch = fo::ClusterEpoch{2};
  FO_REQUIRE(observatory.register_cluster(publisher.next(), advanced).ok());
  const fo::SnapshotHandle after_advance = observatory.snapshot();
  const fo::ClusterRecord* stored = after_advance->find_cluster(cluster);
  FO_REQUIRE(stored != nullptr);
  FO_CHECK_EQ(stored->generation.value(), 2u);
  FO_CHECK(stored->capacity_pools.empty());
  FO_CHECK(stored->readiness == fo::Readiness::Unknown);
}

FO_TEST(observatory, capability_change_requires_a_new_generation) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(1, 1).ok());
  const fo::ClusterId cluster = world.clusters().front();

  fo::CapabilitySet first;
  fo::CapabilityEntry entry;
  entry.key.key = fo::CapabilityKey::PrecisionFp8E4M3;
  entry.value = fo::CapabilityValue::boolean(true);
  FO_REQUIRE(first.put(std::move(entry)).ok());
  FO_REQUIRE(observatory.publish_capability(world.publisher().next(), cluster,
                                            fo::ClusterGeneration{1},
                                            fo::AcceleratorCapabilityGeneration{2}, first)
                 .ok());

  fo::CapabilitySet changed;
  fo::CapabilityEntry other;
  other.key.key = fo::CapabilityKey::PrecisionFp8E4M3;
  other.value = fo::CapabilityValue::boolean(false);
  FO_REQUIRE(changed.put(std::move(other)).ok());
  const fo::Result<fo::IngestResult> same_generation = observatory.publish_capability(
      world.publisher().next(), cluster, fo::ClusterGeneration{1},
      fo::AcceleratorCapabilityGeneration{2}, changed);
  FO_CHECK(!same_generation.ok());
  FO_CHECK(same_generation.error().code() == fo::ErrorCode::Conflict);

  FO_REQUIRE(observatory.publish_capability(world.publisher().next(), cluster,
                                            fo::ClusterGeneration{1},
                                            fo::AcceleratorCapabilityGeneration{3}, changed)
                 .ok());

  fo::CapabilitySet stale;
  FO_REQUIRE(stale.put(std::move(entry)).ok());
  const fo::Result<fo::IngestResult> older = observatory.publish_capability(
      world.publisher().next(), cluster, fo::ClusterGeneration{1},
      fo::AcceleratorCapabilityGeneration{2}, stale);
  FO_CHECK(!older.ok());
  FO_CHECK(older.error().code() == fo::ErrorCode::StaleGeneration);
}

FO_TEST(observatory, placement_supersession_keeps_history_but_not_currentness) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 1).ok());
  fo::WorkloadClassRecord workload_class;
  workload_class.id = fo::WorkloadClassId::unchecked("wc-1");
  FO_REQUIRE(observatory.register_workload_class(world.publisher().next(), workload_class).ok());
  fo::WorkloadRecord workload;
  workload.id = fo::WorkloadId::unchecked("wl-1");
  workload.generation = fo::WorkloadGeneration{1};
  workload.workload_class = workload_class.id;
  workload.required_accelerators = 1;
  FO_REQUIRE(observatory.register_workload(world.publisher().next(), workload).ok());

  const auto publish = [&](const char* id, const char* cluster, std::int64_t at) {
    fo::PlacementRecord placement;
    placement.id = fo::PlacementId::unchecked(id);
    placement.generation = fo::PlacementGeneration{1};
    placement.workload = workload.id;
    placement.workload_generation = fo::WorkloadGeneration{1};
    placement.federation = world.publisher().federation;
    placement.federation_generation = fo::FederationGeneration{1};
    placement.workload_class = workload_class.id;
    placement.selected = fo::ClusterId::unchecked(cluster);
    placement.selected_generation = fo::ClusterGeneration{1};
    placement.selected_epoch = fo::ClusterEpoch{1};
    placement.candidate_completeness = fo::CandidateSetCompleteness::SelectedOnly;
    fo::CandidateObservation observation;
    observation.cluster = placement.selected;
    observation.status = fo::CandidateStatus::Selected;
    observation.basis = fo::ReasonBasis::Observed;
    placement.candidates.push_back(observation);
    fo::PublicationContext context = world.publisher().next();
    context.observed_at = at;
    return observatory.publish_placement(context, placement);
  };

  FO_REQUIRE(publish("placement-new", "cluster-1", 5000).ok());
  const fo::Result<fo::IngestResult> older = publish("placement-old", "cluster-0", 1000);
  FO_REQUIRE(older.ok());
  FO_CHECK(older.value().disposition == fo::IngestDisposition::Superseded);

  const fo::SnapshotHandle snapshot = observatory.snapshot();
  FO_CHECK_EQ(snapshot->placements.size(), 2u);
  const fo::PlacementRecord* newer = snapshot->find_placement(fo::PlacementId::unchecked("placement-new"));
  const fo::PlacementRecord* older_record =
      snapshot->find_placement(fo::PlacementId::unchecked("placement-old"));
  FO_REQUIRE(newer != nullptr);
  FO_REQUIRE(older_record != nullptr);
  FO_CHECK(newer->currentness == fo::Currentness::Current);
  FO_CHECK(older_record->currentness == fo::Currentness::Stale);

  const fo::Result<fo::PlacementExplanation> latest =
      observatory.explain_latest_placement(workload.id);
  FO_REQUIRE(latest.ok());
  FO_CHECK_EQ(latest.value().selected.value(), std::string("cluster-1"));
}

FO_TEST(observatory, snapshot_is_immutable_while_publications_continue) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 1).ok());
  const fo::SnapshotHandle before = observatory.snapshot();
  const std::size_t clusters_before = before->clusters.size();
  const fo::SnapshotGeneration generation_before = before->snapshot_generation;

  fo::SiteRecord extra;
  extra.id = fo::SiteId::unchecked("site-extra");
  extra.generation = fo::SiteGeneration{1};
  extra.federation = world.publisher().federation;
  FO_REQUIRE(observatory.register_site(world.publisher().next(), extra).ok());

  FO_CHECK_EQ(before->clusters.size(), clusters_before);
  FO_CHECK(before->snapshot_generation == generation_before);
  const fo::SnapshotHandle after = observatory.snapshot();
  FO_CHECK(after->snapshot_generation != generation_before);
  FO_CHECK(after->find_site(fo::SiteId::unchecked("site-extra")) != nullptr);
}

FO_TEST(observatory, health_census_tracks_currentness_and_publishers) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 1).ok());
  {
    const fo::SnapshotHandle snapshot = observatory.snapshot();
    FO_CHECK_EQ(snapshot->health.clusters_total, 2u);
    FO_CHECK_EQ(snapshot->health.clusters_current, 2u);
    FO_CHECK_EQ(snapshot->health.publishers_live, 1u);
    FO_CHECK(!snapshot->health.degraded);
  }
  FO_REQUIRE(observatory.fence_publisher(world.publisher().id, world.publisher().boot, "fence").ok());
  {
    const fo::SnapshotHandle snapshot = observatory.snapshot();
    FO_CHECK_EQ(snapshot->health.clusters_current, 0u);
    FO_CHECK_EQ(snapshot->health.clusters_stale, 2u);
    FO_CHECK_EQ(snapshot->health.publishers_fenced, 1u);
    FO_CHECK(snapshot->health.degraded);
  }
}

FO_TEST(observatory, history_bounds_are_enforced_rather_than_silently_dropped) {
  fo::ObservatoryConfig config;
  config.bounds.max_placement_history = 1;
  fo::FederationObservatory observatory(config);
  fixture::World world(observatory);
  FO_REQUIRE(world.build(1, 1).ok());
  fo::WorkloadClassRecord workload_class;
  workload_class.id = fo::WorkloadClassId::unchecked("wc-1");
  FO_REQUIRE(observatory.register_workload_class(world.publisher().next(), workload_class).ok());
  fo::WorkloadRecord workload;
  workload.id = fo::WorkloadId::unchecked("wl-1");
  workload.generation = fo::WorkloadGeneration{1};
  workload.workload_class = workload_class.id;
  workload.required_accelerators = 1;
  FO_REQUIRE(observatory.register_workload(world.publisher().next(), workload).ok());

  const auto publish = [&](const char* id) {
    fo::PlacementRecord placement;
    placement.id = fo::PlacementId::unchecked(id);
    placement.generation = fo::PlacementGeneration{1};
    placement.workload = workload.id;
    placement.workload_generation = fo::WorkloadGeneration{1};
    placement.federation = world.publisher().federation;
    placement.federation_generation = fo::FederationGeneration{1};
    placement.workload_class = workload_class.id;
    placement.selected = world.clusters().front();
    placement.selected_generation = fo::ClusterGeneration{1};
    placement.selected_epoch = fo::ClusterEpoch{1};
    placement.candidate_completeness = fo::CandidateSetCompleteness::SelectedOnly;
    fo::CandidateObservation observation;
    observation.cluster = placement.selected;
    observation.status = fo::CandidateStatus::Selected;
    observation.basis = fo::ReasonBasis::Observed;
    placement.candidates.push_back(observation);
    return observatory.publish_placement(world.publisher().next(), placement);
  };
  FO_REQUIRE(publish("placement-1").ok());
  const fo::Result<fo::IngestResult> second = publish("placement-2");
  FO_CHECK(!second.ok());
  FO_CHECK(second.error().code() == fo::ErrorCode::BoundExceeded);
  FO_CHECK_EQ(observatory.stats().bounds_rejections, 1u);
}

FO_TEST(observatory, invalidate_dynamic_evidence_marks_everything_for_revalidation) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 1).ok());
  FO_REQUIRE(observatory.invalidate_dynamic_evidence("operator request").ok());
  const fo::SnapshotHandle snapshot = observatory.snapshot();
  FO_CHECK_EQ(snapshot->health.clusters_current, 0u);
  FO_CHECK_EQ(snapshot->health.clusters_revalidation_required, 2u);
  FO_CHECK(snapshot->health.revalidation_pending);
  FO_CHECK(snapshot->clusters.front().capacity_pools.empty());
}

FO_TEST(observatory, stats_account_for_every_disposition) {
  fo::FederationObservatory observatory;
  fixture::Publisher publisher;
  FO_REQUIRE(observatory.register_publisher(publisher.next()).ok());
  FO_REQUIRE(observatory.register_federation(publisher.next(), basic_federation(publisher.federation)).ok());
  FO_REQUIRE(observatory.register_federation(publisher.repeat(), basic_federation(publisher.federation)).ok());
  FO_REQUIRE(observatory.fence_publisher(publisher.id, publisher.boot, "fence").ok());
  const fo::Result<fo::IngestResult> refused =
      observatory.register_site(publisher.next(),
                                basic_site(fo::SiteId::unchecked("site-1"), publisher.federation));
  FO_CHECK(!refused.ok());
  const fo::ObservatoryStats stats = observatory.stats();
  FO_CHECK(stats.publications_applied >= 2);
  FO_CHECK(stats.publications_duplicate >= 1);
  FO_CHECK(stats.publications_fenced >= 1);
  FO_CHECK(stats.publisher_registrations == 1);
  FO_CHECK(stats.publisher_fences == 1);
  FO_CHECK(!stats.render().empty());
}

namespace {

fo::WorkloadId add_workload(fixture::World& world, const char* id = "wl-1") {
  fo::WorkloadClassRecord workload_class;
  workload_class.id = fo::WorkloadClassId::unchecked("wc-1");
  FO_REQUIRE(world.observatory()
                 .register_workload_class(world.publisher().next(), workload_class)
                 .ok());
  fo::WorkloadRecord workload;
  workload.id = fo::WorkloadId::unchecked(id);
  workload.generation = fo::WorkloadGeneration{1};
  workload.workload_class = workload_class.id;
  workload.required_accelerators = 1;
  FO_REQUIRE(world.observatory().register_workload(world.publisher().next(), workload).ok());
  return workload.id;
}

fo::PlacementRecord make_placement(const char* id, std::uint64_t generation,
                                   const fo::WorkloadId& workload, const fo::ClusterId& cluster) {
  fo::PlacementRecord placement;
  placement.id = fo::PlacementId::unchecked(id);
  placement.generation = fo::PlacementGeneration{generation};
  placement.workload = workload;
  placement.workload_generation = fo::WorkloadGeneration{1};
  placement.federation = fo::FederationId::unchecked("test-fed");
  placement.selected = cluster;
  placement.candidate_completeness = fo::CandidateSetCompleteness::SelectedOnly;
  return placement;
}

fo::MigrationRecord make_migration(const char* id, const fo::WorkloadId& workload,
                                   const fixture::World& world) {
  fo::MigrationRecord migration;
  migration.id = fo::MigrationId::unchecked(id);
  migration.generation = fo::MigrationGeneration{1};
  migration.workload = workload;
  migration.workload_generation = fo::WorkloadGeneration{1};
  migration.federation = fo::FederationId::unchecked("test-fed");
  migration.source = world.clusters()[0];
  migration.destination = world.clusters()[1];
  return migration;
}

fo::PortabilityAssessment make_portability(const fo::WorkloadId& workload,
                                           const fo::ClusterId& destination,
                                           fo::PortabilityOutcome outcome) {
  fo::PortabilityAssessment assessment;
  assessment.workload = workload;
  assessment.workload_generation = fo::WorkloadGeneration{1};
  assessment.destination = destination;
  assessment.overall = outcome;
  return assessment;
}

fo::CapacityPool plain_pool(const fo::AcceleratorClassId& accelerator_class, std::uint64_t devices) {
  fo::CapacityPool pool;
  pool.pool_id = fo::ResourcePoolId::unchecked("pool-x");
  pool.kind = fo::ResourceKind::Accelerator;
  pool.accelerator_class = accelerator_class;
  pool.ledger = FO_UNWRAP(fo::CapacityLedger::from_components(devices, 0, 0, 0, 0, 0));
  return pool;
}

fo::CapabilitySet one_capability(bool value) {
  fo::CapabilitySet set;
  fo::CapabilityEntry entry;
  entry.key.key = fo::CapabilityKey::PrecisionBf16;
  entry.value = fo::CapabilityValue::boolean(value);
  FO_REQUIRE(set.put(std::move(entry)).ok());
  return set;
}

fo::Currentness cluster_currentness(const fo::FederationObservatory& observatory,
                                    const fo::ClusterId& cluster) {
  const fo::SnapshotHandle snapshot = observatory.snapshot();
  const fo::ClusterRecord* record = snapshot->find_cluster(cluster);
  FO_REQUIRE(record != nullptr);
  return record->currentness;
}

std::string scratch_state(const char* tag) {
  return fo::join_path(std::filesystem::temp_directory_path().string(),
                       std::string("fo-observatory-") + tag + "-" + fo::unique_token() + ".bin");
}

}  // namespace

// "An accepted sequence number re-used for different content is refused as a conflicting
// duplicate" holds for every kind of publication, not only for structural ones.
FO_TEST(observatory, reused_sequence_is_refused_for_dynamic_publications) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 1).ok());
  const fo::WorkloadId workload = add_workload(world);
  const fo::ClusterId cluster = world.clusters().front();
  const auto conflict = [](const fo::Result<fo::IngestResult>& result) {
    return !result.ok() && result.error().code() == fo::ErrorCode::Conflict;
  };
  FO_CHECK(conflict(observatory.publish_capability(
      world.publisher().repeat(), cluster, fo::ClusterGeneration{1},
      fo::AcceleratorCapabilityGeneration{9}, one_capability(true))));
  FO_CHECK(conflict(observatory.publish_capacity(world.publisher().repeat(), cluster,
                                                 fo::ClusterGeneration{1}, fo::CapacityGeneration{9},
                                                 {plain_pool(world.classes().front(), 9)})));
  FO_CHECK(conflict(observatory.publish_portability(
      world.publisher().repeat(),
      make_portability(workload, cluster, fo::PortabilityOutcome::PortableDirect))));
  FO_CHECK(conflict(observatory.retire_cluster(world.publisher().repeat(), cluster,
                                               fo::ClusterGeneration{1}, "replayed")));
  FO_CHECK(cluster_currentness(observatory, cluster) == fo::Currentness::Current);
}

FO_TEST(observatory, registration_under_another_epoch_is_refused) {
  fo::FederationObservatory observatory;
  fixture::Publisher publisher;
  publisher.epoch = fo::CoordinatorEpoch{7};
  const fo::Result<fo::IngestResult> result = observatory.register_publisher(publisher.next());
  FO_REQUIRE(!result.ok());
  FO_CHECK(result.error().code() == fo::ErrorCode::StaleEpoch);
  FO_CHECK(!observatory.publisher_is_live(publisher.id, publisher.boot));
}

FO_TEST(observatory, invalidated_publisher_must_register_again) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(1, 1).ok());
  FO_REQUIRE(observatory.invalidate_dynamic_evidence("operator request").ok());
  const fo::ClusterId cluster = world.clusters().front();
  const fo::Result<fo::IngestResult> refused = observatory.publish_capacity(
      world.publisher().next(), cluster, fo::ClusterGeneration{1}, fo::CapacityGeneration{2},
      {plain_pool(world.classes().front(), 4)});
  FO_REQUIRE(!refused.ok());
  FO_CHECK(refused.error().code() == fo::ErrorCode::StaleBoot);
  FO_CHECK(cluster_currentness(observatory, cluster) == fo::Currentness::RevalidationRequired);
  FO_REQUIRE(observatory.register_publisher(world.publisher().next()).ok());
  FO_REQUIRE(observatory
                 .publish_capacity(world.publisher().next(), cluster, fo::ClusterGeneration{1},
                                   fo::CapacityGeneration{2},
                                   {plain_pool(world.classes().front(), 4)})
                 .ok());
  FO_CHECK(cluster_currentness(observatory, cluster) == fo::Currentness::Current);
}

FO_TEST(observatory, replaced_boot_identity_cannot_publish_or_return) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(1, 1).ok());
  fixture::Publisher replacement;
  replacement.id = world.publisher().id;
  replacement.boot = fo::BootGeneration{3};
  FO_REQUIRE(observatory.register_publisher(replacement.next()).ok());
  FO_CHECK(!observatory.publisher_is_live(world.publisher().id, world.publisher().boot));
  FO_CHECK(cluster_currentness(observatory, world.clusters().front()) == fo::Currentness::Stale);
  const fo::Result<fo::IngestResult> late = observatory.publish_capacity(
      world.publisher().next(), world.clusters().front(), fo::ClusterGeneration{1},
      fo::CapacityGeneration{2}, {plain_pool(world.classes().front(), 4)});
  FO_REQUIRE(!late.ok());
  FO_CHECK(late.error().code() == fo::ErrorCode::StaleBoot);
  fixture::Publisher older;
  older.id = world.publisher().id;
  older.boot = fo::BootGeneration{2};
  FO_CHECK(!observatory.register_publisher(older.next()).ok());
}

FO_TEST(observatory, fencing_ends_the_currentness_of_every_record) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 1).ok());
  const fo::WorkloadId workload = add_workload(world);
  FO_REQUIRE(observatory
                 .publish_placement(world.publisher().next(),
                                    make_placement("p-1", 1, workload, world.clusters()[0]))
                 .ok());
  FO_REQUIRE(observatory
                 .publish_migration(world.publisher().next(), make_migration("m-1", workload, world))
                 .ok());
  FO_REQUIRE(observatory
                 .publish_portability(world.publisher().next(),
                                      make_portability(workload, world.clusters()[1],
                                                       fo::PortabilityOutcome::PortableDirect))
                 .ok());
  FO_REQUIRE(observatory.fence_publisher(world.publisher().id, world.publisher().boot, "died").ok());
  const fo::SnapshotHandle snapshot = observatory.snapshot();
  FO_CHECK(snapshot->accelerator_classes.front().currentness == fo::Currentness::Stale);
  FO_CHECK(snapshot->runtimes.front().currentness == fo::Currentness::Stale);
  FO_CHECK(snapshot->workloads.front().currentness == fo::Currentness::Stale);
  FO_CHECK(snapshot->placements.front().currentness == fo::Currentness::Stale);
  FO_CHECK(snapshot->migrations.front().currentness == fo::Currentness::Stale);
  FO_CHECK(snapshot->portability.front().currentness == fo::Currentness::Stale);
}

FO_TEST(observatory, fences_stay_within_the_bound_the_state_is_read_with) {
  const std::string path = scratch_state("fences");
  fo::ObservatoryConfig config;
  config.bounds.max_publishers = 2;
  fo::FederationObservatory observatory(config);
  const auto fence = [&observatory](const char* id, std::string reason) {
    return observatory.fence_publisher(fo::PublisherId::unchecked(id), fo::BootGeneration{1},
                                       std::move(reason));
  };
  FO_REQUIRE(fence("pub-1", std::string(100000, 'r')).ok());
  FO_CHECK(!fence("not an identifier", "malformed").ok());
  FO_REQUIRE(fence("pub-2", "unseen").ok());
  FO_CHECK(!fence("pub-3", "one too many").ok());
  FO_REQUIRE(observatory.save_state(path).ok());
  fo::FederationObservatory restored(config);
  const fo::Status loaded = restored.load_state(path);
  const fo::Status removed = fo::remove_file_if_present(path);
  (void)removed;
  FO_CHECK(loaded.ok());
}

FO_TEST(observatory, publisher_restarts_do_not_use_up_the_publisher_bound) {
  fo::ObservatoryConfig config;
  config.bounds.max_publishers = 2;
  config.bounds.max_publishers_per_federation = 2;
  fo::FederationObservatory observatory(config);
  for (std::uint64_t boot = 1; boot <= 6; ++boot) {
    fixture::Publisher publisher;
    publisher.boot = fo::BootGeneration{boot};
    FO_REQUIRE(observatory.register_publisher(publisher.next()).ok());
  }
  fixture::Publisher second{"second-publisher"};
  FO_CHECK(observatory.register_publisher(second.next()).ok());
  fixture::Publisher third{"third-publisher"};
  FO_CHECK(!observatory.register_publisher(third.next()).ok());
}

FO_TEST(observatory, late_registration_does_not_revive_a_retired_cluster) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(1, 1).ok());
  const fo::ClusterId cluster = world.clusters().front();
  const fo::SnapshotHandle before = observatory.snapshot();
  fo::ClusterRecord late = *before->find_cluster(cluster);
  FO_REQUIRE(observatory
                 .retire_cluster(world.publisher().next(), cluster, fo::ClusterGeneration{1},
                                 "decommissioned")
                 .ok());
  const fo::Result<fo::IngestResult> result =
      observatory.register_cluster(world.publisher().next(), late);
  FO_CHECK(result.ok() && result.value().disposition == fo::IngestDisposition::Superseded);
  FO_CHECK(cluster_currentness(observatory, cluster) == fo::Currentness::Retired);
  late.generation = fo::ClusterGeneration{2};
  FO_REQUIRE(observatory.register_cluster(world.publisher().next(), late).ok());
  FO_CHECK(cluster_currentness(observatory, cluster) == fo::Currentness::Current);
}

FO_TEST(observatory, registering_the_same_cluster_again_keeps_newer_evidence) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(1, 1).ok());
  const fo::ClusterId cluster = world.clusters().front();
  fo::ClusterRecord registration = *observatory.snapshot()->find_cluster(cluster);
  registration.capacity_pools.clear();
  FO_REQUIRE(observatory
                 .publish_capacity(world.publisher().next(), cluster, fo::ClusterGeneration{1},
                                   fo::CapacityGeneration{5},
                                   {plain_pool(world.classes().front(), 6)})
                 .ok());
  FO_REQUIRE(observatory.register_cluster(world.publisher().next(), registration).ok());
  const fo::SnapshotHandle snapshot = observatory.snapshot();
  const fo::ClusterRecord* stored = snapshot->find_cluster(cluster);
  FO_CHECK_EQ(stored->capacity_generation.value(), 5u);
  FO_REQUIRE(stored->capacity_pools.size() == 1);
  FO_CHECK_EQ(stored->capacity_pools.front().ledger.nominal, 6u);
  const fo::Result<fo::IngestResult> old_capacity = observatory.publish_capacity(
      world.publisher().next(), cluster, fo::ClusterGeneration{1}, fo::CapacityGeneration{3},
      {plain_pool(world.classes().front(), 99)});
  FO_CHECK(!old_capacity.ok());
}

FO_TEST(observatory, capability_of_a_new_incarnation_does_not_carry_old_capacity) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(1, 1).ok());
  const fo::ClusterId cluster = world.clusters().front();
  FO_REQUIRE(observatory
                 .publish_capability(world.publisher().next(), cluster, fo::ClusterGeneration{2},
                                     fo::AcceleratorCapabilityGeneration{2}, one_capability(true))
                 .ok());
  const fo::SnapshotHandle snapshot = observatory.snapshot();
  const fo::ClusterRecord* stored = snapshot->find_cluster(cluster);
  FO_CHECK_EQ(stored->generation.value(), 2u);
  FO_CHECK(stored->capacity_pools.empty());
  FO_CHECK(stored->readiness == fo::Readiness::Unknown);
}

FO_TEST(observatory, identical_capacity_is_suppressed_as_a_duplicate) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(1, 1).ok());
  const fo::ClusterId cluster = world.clusters().front();
  const std::vector<fo::CapacityPool> pools = {plain_pool(world.classes().front(), 7)};
  FO_REQUIRE(observatory
                 .publish_capacity(world.publisher().next(), cluster, fo::ClusterGeneration{1},
                                   fo::CapacityGeneration{2}, pools)
                 .ok());
  const fo::Result<fo::IngestResult> again = observatory.publish_capacity(
      world.publisher().next(), cluster, fo::ClusterGeneration{1}, fo::CapacityGeneration{2}, pools);
  FO_REQUIRE(again.ok());
  FO_CHECK(again.value().disposition == fo::IngestDisposition::Duplicate);
}

FO_TEST(observatory, evidence_under_a_foreign_federation_is_refused) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(1, 1).ok());
  fixture::Publisher other{"other-publisher"};
  other.federation = fo::FederationId::unchecked("other-fed");
  FO_REQUIRE(observatory.register_publisher(other.next()).ok());
  FO_REQUIRE(observatory.register_federation(other.next(), basic_federation(other.federation)).ok());
  const fo::Result<fo::IngestResult> result = observatory.publish_capacity(
      other.next(), world.clusters().front(), fo::ClusterGeneration{1}, fo::CapacityGeneration{2},
      {plain_pool(world.classes().front(), 4)});
  FO_CHECK(!result.ok());
}

FO_TEST(observatory, the_next_placement_becomes_the_only_current_one) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 1).ok());
  const fo::WorkloadId workload = add_workload(world);
  FO_REQUIRE(observatory
                 .publish_placement(world.publisher().next(),
                                    make_placement("p-1", 1, workload, world.clusters()[0]))
                 .ok());
  const fo::Result<fo::IngestResult> second = observatory.publish_placement(
      world.publisher().next(), make_placement("p-2", 1, workload, world.clusters()[1]));
  FO_REQUIRE(second.ok());
  FO_CHECK(second.value().disposition == fo::IngestDisposition::Applied);
  const fo::SnapshotHandle snapshot = observatory.snapshot();
  FO_CHECK(snapshot->find_placement(fo::PlacementId::unchecked("p-1"))->currentness ==
           fo::Currentness::Stale);
  FO_CHECK(snapshot->find_placement(fo::PlacementId::unchecked("p-2"))->currentness ==
           fo::Currentness::Current);
  const fo::PlacementExplanation explanation =
      FO_UNWRAP(observatory.explain_latest_placement(workload));
  FO_CHECK_EQ(explanation.selected.value(), world.clusters()[1].value());
}

FO_TEST(observatory, stored_history_can_be_updated_when_the_bound_is_reached) {
  fo::ObservatoryConfig config;
  config.bounds.max_placement_history = 1;
  config.bounds.max_migration_history = 1;
  fo::FederationObservatory observatory(config);
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 1).ok());
  const fo::WorkloadId workload = add_workload(world);
  FO_REQUIRE(observatory
                 .publish_placement(world.publisher().next(),
                                    make_placement("p-1", 1, workload, world.clusters()[0]))
                 .ok());
  FO_CHECK(observatory
               .publish_placement(world.publisher().next(),
                                  make_placement("p-1", 2, workload, world.clusters()[1]))
               .ok());
  fo::MigrationRecord migration = make_migration("m-1", workload, world);
  FO_REQUIRE(observatory.publish_migration(world.publisher().next(), migration).ok());
  migration.generation = fo::MigrationGeneration{2};
  FO_CHECK(observatory.publish_migration(world.publisher().next(), migration).ok());
}

FO_TEST(observatory, without_history_only_the_latest_record_per_workload_is_kept) {
  fo::ObservatoryConfig config;
  config.retain_history = false;
  fo::FederationObservatory observatory(config);
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 1).ok());
  const fo::WorkloadId workload = add_workload(world);
  for (const char* id : {"p-1", "p-2", "p-3"}) {
    FO_REQUIRE(observatory
                   .publish_placement(world.publisher().next(),
                                      make_placement(id, 1, workload, world.clusters()[0]))
                   .ok());
  }
  for (const char* id : {"m-1", "m-2"}) {
    FO_REQUIRE(observatory
                   .publish_migration(world.publisher().next(), make_migration(id, workload, world))
                   .ok());
  }
  const fo::SnapshotHandle snapshot = observatory.snapshot();
  FO_REQUIRE(snapshot->placements.size() == 1);
  FO_CHECK_EQ(snapshot->placements.front().id.value(), std::string("p-3"));
  FO_REQUIRE(snapshot->migrations.size() == 1);
  FO_CHECK_EQ(snapshot->migrations.front().id.value(), std::string("m-2"));
}

FO_TEST(observatory, configured_totals_are_enforced) {
  const auto refused_by_bound = [](const fo::Result<fo::IngestResult>& result) {
    return !result.ok() && result.error().code() == fo::ErrorCode::BoundExceeded;
  };
  {
    fo::ObservatoryConfig config;
    config.bounds.max_history_per_federation = 1;
    fo::FederationObservatory observatory(config);
    fixture::World world(observatory);
    FO_REQUIRE(world.build(1, 1).ok());
    const fo::WorkloadId workload = add_workload(world);
    FO_REQUIRE(observatory
                   .publish_placement(world.publisher().next(),
                                      make_placement("p-1", 1, workload, world.clusters()[0]))
                   .ok());
    FO_CHECK(refused_by_bound(observatory.publish_placement(
        world.publisher().next(), make_placement("p-2", 1, workload, world.clusters()[0]))));
  }
  {
    fo::ObservatoryConfig config;
    config.bounds.max_pools_per_cluster = 1;
    config.bounds.max_capacity_records = 1;
    fo::FederationObservatory observatory(config);
    fixture::World world(observatory);
    FO_REQUIRE(world.build(1, 1).ok());
    fo::CapacityPool second = plain_pool(world.classes().front(), 1);
    second.pool_id = fo::ResourcePoolId::unchecked("pool-y");
    FO_CHECK(refused_by_bound(observatory.publish_capacity(
        world.publisher().next(), world.clusters().front(), fo::ClusterGeneration{1},
        fo::CapacityGeneration{2}, {plain_pool(world.classes().front(), 1), second})));
    fo::ClusterRecord another = basic_cluster(fo::ClusterId::unchecked("cluster-x"),
                                              fo::SiteId::unchecked("site-0"),
                                              world.publisher().federation);
    FO_REQUIRE(observatory.register_cluster(world.publisher().next(), another).ok());
    FO_CHECK(refused_by_bound(observatory.publish_capacity(
        world.publisher().next(), another.id, fo::ClusterGeneration{1}, fo::CapacityGeneration{1},
        {plain_pool(world.classes().front(), 1)})));
  }
  {
    fo::ObservatoryConfig config;
    config.bounds.max_capability_entries = 1;
    fo::FederationObservatory observatory(config);
    fixture::Publisher publisher;
    FO_REQUIRE(observatory.register_publisher(publisher.next()).ok());
    fo::RuntimeRecord runtime;
    runtime.id = fo::RuntimeId::unchecked("runtime-1");
    runtime.generation = fo::RuntimeGeneration{1};
    runtime.capabilities = one_capability(true);
    FO_REQUIRE(observatory.register_runtime(publisher.next(), runtime).ok());
    runtime.id = fo::RuntimeId::unchecked("runtime-2");
    FO_CHECK(refused_by_bound(observatory.register_runtime(publisher.next(), runtime)));
  }
}

FO_TEST(observatory, every_superseded_migration_refuses_stage_events) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 1).ok());
  const fo::WorkloadId workload = add_workload(world);
  FO_REQUIRE(observatory
                 .publish_migration(world.publisher().next(), make_migration("m-1", workload, world))
                 .ok());
  fo::MigrationRecord second = make_migration("m-2", workload, world);
  second.supersedes = fo::MigrationId::unchecked("m-1");
  FO_REQUIRE(observatory.publish_migration(world.publisher().next(), second).ok());
  fo::MigrationRecord third = make_migration("m-3", workload, world);
  third.supersedes = second.id;
  FO_REQUIRE(observatory.publish_migration(world.publisher().next(), third).ok());
  for (const char* id : {"m-1", "m-2"}) {
    const fo::Result<fo::IngestResult> late = observatory.publish_migration_stage(
        world.publisher().next(), fo::MigrationId::unchecked(id), fo::MigrationGeneration{1},
        fo::MigrationStage::SourceQuiescing, "late");
    FO_REQUIRE(!late.ok());
    FO_CHECK(late.error().code() == fo::ErrorCode::StaleGeneration);
  }
  FO_CHECK(observatory
               .publish_migration_stage(world.publisher().next(), third.id,
                                        fo::MigrationGeneration{1},
                                        fo::MigrationStage::SourceQuiescing, "current")
               .ok());
}

FO_TEST(observatory, a_replacement_publisher_can_finish_a_migration) {
  const std::string path = scratch_state("migration");
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 1).ok());
  const fo::WorkloadId workload = add_workload(world);
  const fo::MigrationId id = fo::MigrationId::unchecked("m-1");
  FO_REQUIRE(observatory
                 .publish_migration(world.publisher().next(), make_migration("m-1", workload, world))
                 .ok());
  FO_REQUIRE(observatory
                 .publish_migration_stage(world.publisher().next(), id, fo::MigrationGeneration{1},
                                          fo::MigrationStage::SourceQuiescing, "first process")
                 .ok());
  FO_REQUIRE(observatory.fence_publisher(world.publisher().id, world.publisher().boot, "died").ok());
  // The new process counts its own stream from one again.
  fixture::Publisher replacement;
  replacement.boot = fo::BootGeneration{2};
  FO_REQUIRE(observatory.register_publisher(replacement.next()).ok());
  FO_REQUIRE(observatory
                 .publish_migration_stage(replacement.next(), id, fo::MigrationGeneration{1},
                                          fo::MigrationStage::Failed, "second process")
                 .ok());
  FO_CHECK(observatory.snapshot()->find_migration(id)->validate().ok());
  FO_REQUIRE(observatory.save_state(path).ok());
  const fo::Status removed = fo::remove_file_if_present(path);
  (void)removed;
}

FO_TEST(observatory, a_repeated_stage_event_is_a_duplicate) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 1).ok());
  const fo::WorkloadId workload = add_workload(world);
  FO_REQUIRE(observatory
                 .publish_migration(world.publisher().next(), make_migration("m-1", workload, world))
                 .ok());
  const auto stage = [&](const fo::PublicationContext& context, const char* detail) {
    return observatory.publish_migration_stage(context, fo::MigrationId::unchecked("m-1"),
                                               fo::MigrationGeneration{1},
                                               fo::MigrationStage::SourceQuiescing, detail);
  };
  FO_REQUIRE(stage(world.publisher().next(), "quiescing").ok());
  const fo::Result<fo::IngestResult> again = stage(world.publisher().repeat(), "quiescing");
  FO_REQUIRE(again.ok());
  FO_CHECK(again.value().disposition == fo::IngestDisposition::Duplicate);
  const fo::Result<fo::IngestResult> changed = stage(world.publisher().repeat(), "other content");
  FO_REQUIRE(!changed.ok());
  FO_CHECK(changed.error().code() == fo::ErrorCode::Conflict);
}

FO_TEST(observatory, revalidation_after_an_unknown_outcome_can_be_saved) {
  const std::string path = scratch_state("outcome");
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 1).ok());
  const fo::WorkloadId workload = add_workload(world);
  FO_REQUIRE(observatory
                 .publish_migration(world.publisher().next(), make_migration("m-1", workload, world))
                 .ok());
  for (const fo::MigrationStage stage :
       {fo::MigrationStage::OutcomeUnknown, fo::MigrationStage::RevalidationRequired}) {
    FO_REQUIRE(observatory
                   .publish_migration_stage(world.publisher().next(),
                                            fo::MigrationId::unchecked("m-1"),
                                            fo::MigrationGeneration{1}, stage, "")
                   .ok());
  }
  const fo::Status saved = observatory.save_state(path);
  const fo::Status removed = fo::remove_file_if_present(path);
  (void)removed;
  FO_CHECK(saved.ok());
}

FO_TEST(observatory, a_record_that_could_not_be_read_back_is_refused) {
  const std::string path = scratch_state("unreadable");
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(1, 1).ok());
  FO_CHECK(!observatory
                .register_site(world.publisher().next(),
                               basic_site(fo::SiteId::unchecked("not an identifier"),
                                          world.publisher().federation))
                .ok());
  fo::SiteRecord long_text = basic_site(fo::SiteId::unchecked("site-long"),
                                        world.publisher().federation);
  long_text.region = std::string(fo::kMaxStringFieldBytes + 1, 'r');
  FO_CHECK(!observatory.register_site(world.publisher().next(), long_text).ok());
  fo::ArtifactRecord artifact;
  artifact.id = fo::ArtifactId::unchecked("artifact-many");
  artifact.generation = fo::ArtifactGeneration{1};
  for (int i = 0; i < 65; ++i) {
    artifact.target_architectures.push_back("arch-" + std::to_string(i));
  }
  FO_CHECK(!observatory.register_artifact(world.publisher().next(), artifact).ok());
  FO_REQUIRE(observatory.save_state(path).ok());
  fo::FederationObservatory restored;
  const fo::Status loaded = restored.load_state(path);
  const fo::Status removed = fo::remove_file_if_present(path);
  (void)removed;
  FO_CHECK(loaded.ok());
}

FO_TEST(observatory, a_later_portability_assessment_replaces_the_stored_one) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 1).ok());
  const fo::WorkloadId workload = add_workload(world);
  const fo::ClusterId destination = world.clusters()[1];
  const fo::PortabilityAssessment first =
      make_portability(workload, destination, fo::PortabilityOutcome::PortableDirect);
  FO_REQUIRE(observatory.publish_portability(world.publisher().next(), first).ok());
  const fo::Result<fo::IngestResult> again =
      observatory.publish_portability(world.publisher().next(), first);
  FO_CHECK(again.ok() && again.value().disposition == fo::IngestDisposition::Duplicate);
  const fo::Result<fo::IngestResult> changed = observatory.publish_portability(
      world.publisher().next(),
      make_portability(workload, destination, fo::PortabilityOutcome::NotPortableArtifact));
  FO_CHECK(changed.ok() && changed.value().disposition == fo::IngestDisposition::Applied);
  FO_CHECK(FO_UNWRAP(observatory.portability(workload, destination)).overall ==
           fo::PortabilityOutcome::NotPortableArtifact);
}

// The verdict is about the accelerators the cluster has, not about those the workload names.
FO_TEST(observatory, compatibility_is_assessed_against_the_class_of_the_cluster) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 2).ok());
  const fo::WorkloadId id = add_workload(world);
  fo::WorkloadRecord workload = *observatory.snapshot()->find_workload(id);
  workload.generation = fo::WorkloadGeneration{2};
  workload.acceptable_accelerator_classes = {world.classes()[0]};
  FO_REQUIRE(observatory.register_workload(world.publisher().next(), workload).ok());
  const fo::CompatibilityAssessment has_it =
      FO_UNWRAP(observatory.compatibility(world.clusters()[0], id));
  FO_CHECK(has_it.overall == fo::CompatibilityOutcome::Compatible);
  const fo::CompatibilityAssessment other =
      FO_UNWRAP(observatory.compatibility(world.clusters()[1], id));
  FO_CHECK_EQ(other.target_accelerator_class.value(), world.classes()[1].value());
  FO_CHECK(other.overall == fo::CompatibilityOutcome::IncompatibleArchitecture);
}

FO_TEST(observatory, migration_portability_is_computed_from_the_source_of_the_migration) {
  fo::FederationObservatory observatory;
  fixture::World world(observatory);
  FO_REQUIRE(world.build(2, 2).ok());
  const fo::WorkloadId workload = add_workload(world);
  FO_REQUIRE(observatory
                 .publish_migration(world.publisher().next(), make_migration("m-1", workload, world))
                 .ok());
  // The workload already runs at the destination when the migration is analysed.
  FO_REQUIRE(observatory
                 .publish_placement(world.publisher().next(),
                                    make_placement("p-1", 1, workload, world.clusters()[1]))
                 .ok());
  const fo::MigrationAnalysis analysis =
      FO_UNWRAP(observatory.migration_analysis(fo::MigrationId::unchecked("m-1")));
  FO_CHECK_EQ(analysis.portability.source.value(), world.clusters()[0].value());
  const fo::PortabilityDimensionResult* runtime =
      analysis.portability.find(fo::PortabilityDimension::RuntimeApi);
  FO_REQUIRE(runtime != nullptr);
  FO_CHECK(runtime->outcome == fo::PortabilityOutcome::NotPortableRuntime);
}

FO_TEST(observatory, a_truncated_snapshot_does_not_claim_that_a_record_is_missing) {
  fo::ObservatoryConfig config;
  config.bounds.max_snapshot_bytes = 1024;
  fo::FederationObservatory observatory(config);
  fixture::World world(observatory);
  FO_REQUIRE(world.build(4, 1).ok());
  const fo::WorkloadId workload = add_workload(world);
  FO_REQUIRE(observatory
                 .publish_placement(world.publisher().next(),
                                    make_placement("p-1", 1, workload, world.clusters()[0]))
                 .ok());
  FO_REQUIRE(observatory.snapshot()->truncated);
  const fo::Result<fo::PlacementExplanation> explanation =
      observatory.explain_placement(fo::PlacementId::unchecked("p-1"));
  FO_REQUIRE(!explanation.ok());
  FO_CHECK(explanation.error().code() == fo::ErrorCode::BoundExceeded);
}
