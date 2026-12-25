// Federation Observatory - Apache License 2.0 - Copyright 2026 Summon Software Labs.
#pragma once

#include <cstdint>

namespace fo {

// This enumeration has a header of its own because ids.hpp includes it first: some keys have
// the name of a generation type, and GCC and Clang builds treat a declaration that hides an
// earlier one as an error.

/// Typed, enumerated capability keys. New keys are added to this enumeration rather
/// than smuggled in as free-form strings; sites that need vendor-private capability
/// names use CapabilityKey::Custom together with a validated CapabilityKeyId.
enum class CapabilityKey : std::uint16_t {
  Unknown = 0,
  // AcceleratorArchitecture
  AcceleratorArchitecture = 1,
  AcceleratorVendor = 2,
  AcceleratorFamily = 3,
  AcceleratorModel = 4,
  ComputeCapability = 5,
  // PrecisionSupport
  PrecisionFp64 = 20,
  PrecisionFp32 = 21,
  PrecisionTf32 = 22,
  PrecisionFp16 = 23,
  PrecisionBf16 = 24,
  PrecisionFp8E4M3 = 25,
  PrecisionFp8E5M2 = 26,
  PrecisionFp6 = 27,
  PrecisionInt8 = 28,
  PrecisionInt4 = 29,
  PrecisionFp4 = 30,
  // MemorySize / MemoryBandwidthClass
  MemoryBytes = 40,
  MemoryBandwidthGbps = 41,
  MemoryType = 42,
  MemoryEcc = 43,
  // Interconnect
  InterconnectType = 60,
  InterconnectBandwidthGbps = 61,
  NvlinkGeneration = 62,
  PcieGeneration = 63,
  // PartitionSupport
  PartitionSupport = 80,
  PartitionModes = 81,
  PartitionGeometry = 82,
  PartitionMaxInstances = 83,
  // RuntimeApi / DriverApi
  RuntimeApi = 100,
  RuntimeVersion = 101,
  RuntimeAbi = 102,
  RuntimeGeneration = 103,
  DriverApi = 104,
  DriverVersion = 105,
  DriverAbi = 106,
  DriverGeneration = 107,
  // CompilerTarget / KernelFormat
  CompilerTarget = 120,
  CompilerVersion = 121,
  KernelFormat = 122,
  KernelArchitectures = 123,
  // CollectiveSupport
  CollectiveSupport = 140,
  CollectiveBackend = 141,
  CollectiveMaxGroupSize = 142,
  // Fabric capabilities
  RdmaCapability = 160,
  GpuDirectCapability = 161,
  GpuDirectStorage = 162,
  CxlCapability = 163,
  DpuSmartNicCapability = 164,
  // Artifact-shaped capabilities
  ArtifactFormat = 180,
  ArtifactFormats = 181,
  QuantizationSupport = 182,
  QuantizationFormats = 183,
  SparseExecutionSupport = 184,
  InferenceServingBackend = 185,
  // Environment
  FirmwareGeneration = 200,
  ContainerRuntime = 201,
  OperatingSystem = 202,
  SecurityIsolation = 203,
  OffloadCapability = 204,
  // Extensibility
  Custom = 4096,
};

}  // namespace fo
