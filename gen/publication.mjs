// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from publication.proto by generate_publication.mjs.
const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
const text = value => typeof value === "string";
const boolean = value => typeof value === "boolean";
const safeId = value => Number.isSafeInteger(value) && value >= 0;
const uint32 = value => safeId(value) && value <= 0xffffffff;

const isCargoDependency = value => object(value) &&
  Object.hasOwn(value, "name") && text(value.name) &&
  Object.hasOwn(value, "req") && text(value.req) &&
  Object.hasOwn(value, "source") && (value.source === null || text(value.source)) &&
  (!Object.hasOwn(value, "package") || (value.package === null || text(value.package))) &&
  (!Object.hasOwn(value, "kind") || (value.kind === null || text(value.kind))) &&
  (!Object.hasOwn(value, "path") || text(value.path));

const isCargoPackage = value => object(value) &&
  Object.hasOwn(value, "name") && text(value.name) &&
  Object.hasOwn(value, "version") && text(value.version) &&
  Object.hasOwn(value, "publish") && (value.publish === null || (Array.isArray(value.publish) && value.publish.every(text))) &&
  Object.hasOwn(value, "dependencies") && (Array.isArray(value.dependencies) && value.dependencies.every(isCargoDependency)) &&
  (!Object.hasOwn(value, "manifest_path") || text(value.manifest_path)) &&
  (!Object.hasOwn(value, "source") || (value.source === null || text(value.source)));

const isCargoMetadata = value => object(value) &&
  Object.hasOwn(value, "packages") && (Array.isArray(value.packages) && value.packages.every(isCargoPackage)) &&
  (!Object.hasOwn(value, "workspace_root") || text(value.workspace_root)) &&
  (!Object.hasOwn(value, "target_directory") || text(value.target_directory));

const isWorkflowRun = value => object(value) &&
  Object.hasOwn(value, "attempt") && uint32(value.attempt) &&
  Object.hasOwn(value, "conclusion") && (value.conclusion === null || text(value.conclusion)) &&
  Object.hasOwn(value, "databaseId") && safeId(value.databaseId) &&
  Object.hasOwn(value, "displayTitle") && text(value.displayTitle) &&
  Object.hasOwn(value, "event") && text(value.event) &&
  Object.hasOwn(value, "headBranch") && text(value.headBranch) &&
  Object.hasOwn(value, "headSha") && text(value.headSha) &&
  Object.hasOwn(value, "status") && text(value.status);

const isStep = value => object(value) &&
  Object.hasOwn(value, "name") && text(value.name) &&
  Object.hasOwn(value, "status") && text(value.status) &&
  Object.hasOwn(value, "conclusion") && (value.conclusion === null || text(value.conclusion));

const isJob = value => object(value) &&
  Object.hasOwn(value, "name") && text(value.name) &&
  Object.hasOwn(value, "status") && text(value.status) &&
  Object.hasOwn(value, "conclusion") && text(value.conclusion) &&
  (!Object.hasOwn(value, "steps") || (Array.isArray(value.steps) && value.steps.every(isStep)));

const isWorkflowJobs = value => object(value) &&
  Object.hasOwn(value, "jobs") && (Array.isArray(value.jobs) && value.jobs.every(isJob));

const isRepository = value => object(value) &&
  Object.hasOwn(value, "full_name") && text(value.full_name);

const isNativeRun = value => object(value) &&
  Object.hasOwn(value, "id") && safeId(value.id) &&
  Object.hasOwn(value, "head_sha") && text(value.head_sha) &&
  Object.hasOwn(value, "status") && text(value.status) &&
  Object.hasOwn(value, "conclusion") && text(value.conclusion) &&
  Object.hasOwn(value, "path") && text(value.path) &&
  Object.hasOwn(value, "repository") && isRepository(value.repository);

const isNativeRuns = value => object(value) &&
  Object.hasOwn(value, "workflow_runs") && (Array.isArray(value.workflow_runs) && value.workflow_runs.every(isNativeRun));

const isNativeArtifact = value => object(value) &&
  Object.hasOwn(value, "name") && text(value.name) &&
  Object.hasOwn(value, "id") && safeId(value.id) &&
  Object.hasOwn(value, "size_in_bytes") && safeId(value.size_in_bytes) &&
  Object.hasOwn(value, "expired") && boolean(value.expired) &&
  (!Object.hasOwn(value, "digest") || (value.digest === null || text(value.digest)));

const isNativeArtifacts = value => object(value) &&
  Object.hasOwn(value, "artifacts") && (Array.isArray(value.artifacts) && value.artifacts.every(isNativeArtifact));

const isPortalStatus = value => object(value) &&
  Object.hasOwn(value, "deploymentId") && text(value.deploymentId) &&
  Object.hasOwn(value, "deploymentState") && text(value.deploymentState) &&
  (!Object.hasOwn(value, "purls") || (Array.isArray(value.purls) && value.purls.every(text)));

const isCorpusLicense = value => object(value) &&
  Object.hasOwn(value, "declared") && text(value.declared) &&
  Object.hasOwn(value, "note") && text(value.note);

const isCorpusSource = value => object(value) &&
  Object.hasOwn(value, "source_id") && text(value.source_id) &&
  Object.hasOwn(value, "name") && text(value.name) &&
  Object.hasOwn(value, "website_url") && text(value.website_url) &&
  Object.hasOwn(value, "source_tree_url") && text(value.source_tree_url) &&
  Object.hasOwn(value, "commit") && text(value.commit) &&
  (!Object.hasOwn(value, "schema_or_revision") || text(value.schema_or_revision)) &&
  (!Object.hasOwn(value, "retrieved_at") || text(value.retrieved_at)) &&
  Object.hasOwn(value, "license") && isCorpusLicense(value.license);

const isCorpusCoverage = value => object(value) &&
  Object.hasOwn(value, "reallyme_algorithm") && text(value.reallyme_algorithm) &&
  Object.hasOwn(value, "source_id") && text(value.source_id) &&
  Object.hasOwn(value, "status") && text(value.status) &&
  Object.hasOwn(value, "upstream_path") && (value.upstream_path === null || text(value.upstream_path));

const isCorpusFile = value => object(value) &&
  Object.hasOwn(value, "source_id") && text(value.source_id) &&
  Object.hasOwn(value, "upstream_url") && text(value.upstream_url) &&
  Object.hasOwn(value, "local_path") && text(value.local_path) &&
  Object.hasOwn(value, "sha256") && text(value.sha256) &&
  Object.hasOwn(value, "format") && text(value.format);

const isDerivedFile = value => object(value) &&
  Object.hasOwn(value, "source_id") && text(value.source_id) &&
  Object.hasOwn(value, "generator") && text(value.generator) &&
  Object.hasOwn(value, "input_path") && text(value.input_path) &&
  Object.hasOwn(value, "local_path") && text(value.local_path) &&
  Object.hasOwn(value, "reference_archive_url") && text(value.reference_archive_url) &&
  Object.hasOwn(value, "reference_archive_sha256") && text(value.reference_archive_sha256) &&
  Object.hasOwn(value, "sha256") && text(value.sha256) &&
  Object.hasOwn(value, "format") && text(value.format);

const isExternalProvenance = value => object(value) &&
  Object.hasOwn(value, "schema_version") && uint32(value.schema_version) &&
  Object.hasOwn(value, "retrieved_at") && text(value.retrieved_at) &&
  Object.hasOwn(value, "sources") && (Array.isArray(value.sources) && value.sources.every(isCorpusSource)) &&
  Object.hasOwn(value, "coverage") && (Array.isArray(value.coverage) && value.coverage.every(isCorpusCoverage)) &&
  Object.hasOwn(value, "files") && (Array.isArray(value.files) && value.files.every(isCorpusFile)) &&
  Object.hasOwn(value, "derived_files") && (Array.isArray(value.derived_files) && value.derived_files.every(isDerivedFile));

export function decodeCargoMetadata(source) {
  const value = JSON.parse(source);
  if (!(isCargoMetadata(value))) throw new TypeError("invalid CargoMetadata record");
  return value;
}

export function decodeWorkflowRuns(source) {
  const value = JSON.parse(source);
  if (!(Array.isArray(value) && value.every(isWorkflowRun))) throw new TypeError("invalid WorkflowRun record");
  return value;
}

export function decodeWorkflowJobs(source) {
  const value = JSON.parse(source);
  if (!(isWorkflowJobs(value))) throw new TypeError("invalid WorkflowJobs record");
  return value;
}

export function decodeNativeRuns(source) {
  const value = JSON.parse(source);
  if (!(isNativeRuns(value))) throw new TypeError("invalid NativeRuns record");
  return value;
}

export function decodeNativeArtifacts(source) {
  const value = JSON.parse(source);
  if (!(isNativeArtifacts(value))) throw new TypeError("invalid NativeArtifacts record");
  return value;
}

export function decodePortalStatus(source) {
  const value = JSON.parse(source);
  if (!(isPortalStatus(value))) throw new TypeError("invalid PortalStatus record");
  return value;
}

export function encodeExternalProvenance(value) {
  if (!isExternalProvenance(value)) throw new TypeError("invalid ExternalProvenance record");
  const source = JSON.stringify(value, null, 2) + "\n";
  if (!isExternalProvenance(JSON.parse(source))) throw new TypeError("invalid serialized ExternalProvenance record");
  return source;
}

export function decodeExternalProvenance(source) {
  const value = JSON.parse(source);
  if (encodeExternalProvenance(value) !== source) throw new TypeError("noncanonical ExternalProvenance record");
  return value;
}
