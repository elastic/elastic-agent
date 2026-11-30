## 9.6.0 [elastic-agent-release-notes-9.6.0]

_This release also includes: [Breaking changes](/release-notes/breaking-changes.md#elastic-agent-9.6.0-breaking-changes)._


### Features and enhancements [elastic-agent-9.6.0-features-enhancements]


* Support Oauth2 authentication on Kafka output. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Support Kafka timeout configuration in OTel runtime. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

* Allow using the otel runtime for dynamic inputs. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Add support for multiple upgrade artifact source URIs. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  Adds an ordered agent.download.sources list for multiple upgrade artifact source URIs. The upgrader will try each URI until a valid artifact is retrieved. The existing sourceURI setting is deprecated but remains supported for backward compatibility.
* Add support for the Fleet RESTART action. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) [#3367](https://github.com/elastic/elastic-agent/issues/3367)

  Managed Elastic Agents now handle a dedicated RESTART action from Fleet. The action is persisted, the agent re-executes reusing the upgrade restart machinery, and the action is acknowledged on the next startup once the restart has completed. The acknowledgement is retried until Fleet confirms receipt or the action expires.
  
* Register the `synthetics/api` input so API Journey monitors can run. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  Heartbeat gained an `api` monitor type (elastic/beats#50802) for Synthetics API Journeys, exposed to Fleet policies as the `synthetics/api` input. The Elastic Distribution for OpenTelemetry Collector&#39;s component spec only listed `synthetics/browser`, `synthetics/http`, `synthetics/icmp`, and `synthetics/tcp`, so agents rejected `synthetics/api` with &#34;input not supported - ensure you have installed the correct flavor&#34; and API Journey monitors on private locations never ran. This adds `synthetics/api` to the spec alongside the other Heartbeat-backed inputs.
  
* Add Syslog receiver to EDOT Collector. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Add OpenShift support to the Helm chart. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  The elastic-agent Helm chart now supports OpenShift. The chart detects
  OpenShift and creates the SecurityContextConstraints and RBAC objects that the
  agent needs to run on OpenShift. The `agent.unprivileged` value can be
  configured to run the agent with least-privilege permissions.
  
* Add OpenShift support to the Kustomize manifests. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  The elastic-agent standalone Kustomize manifests now have an OpenShift overlay
  in `deploy/kubernetes/elastic-agent-kustomize/openshift/default`. The overlay
  creates the SecurityContextConstraints and RBAC objects that the agent and
  kube-state-metrics need to run on OpenShift.
  
* Include MacOS `-fips` artifacts for `amd64` and `aarch64` in `elastic-agent-package`. [#17099](https://github.com/elastic/elastic-agent/pull/17099) 
* Add Adaptive Tail Sampling processor to EDOT Collector. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Add the Elastic Agent tags to the tags field of events. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  Elastic Agent adds its tags from Fleet or from the standalone configuration to the tags field of the events that it collects. The tags that an integration sets stay and the agent tags come after them. To use this feature, enable the agent.features.include_tags_in_events.enabled flag.
* Add the OpenTelemetry prometheusremotewriteexporter. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) [#14585](https://github.com/elastic/elastic-agent/issues/14585)
* Add the Elastic prometheusscrape receiver (Prometheus passthrough). [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) [#17450](https://github.com/elastic/elastic-agent/issues/17450)
* Support Packetbeat on Windows ARM64. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  The Elastic Agent package for Windows ARM64 includes the Npcap installer and can capture network traffic on Windows ARM64 hosts.
* Add the sigv4auth extension to the EDOT Collector. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Report host total physical memory as `host.memory` in agent metadata. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  The Elastic Agent now includes the host&#39;s total physical memory (in bytes) as
  `host.memory` in the local metadata sent to Fleet on enrollment and check-in.
  This lets Fleet distinguish the agent&#39;s own process memory usage from the total
  RAM available on the host.
  
* Reserve diskspace before downloading upgrade artifact. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  The upgrader will now reserve the required diskspace for an upgrade, failing an upgrade early prior to artifact download if it detects that there&#39;s insufficient diskspace available.
* Enable heartbeat inputs in FIPS mode. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Add Kerberos authentication support for Kafka outputs in the OTel runtime. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Reduce Elastic Agent resource usage when collecting Kubernetes container logs. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  The Kubernetes integration container logs input, when its `Single input` setting is enabled (the default), is now collected by a single log input watching all container log files, instead of one input per running container. Agent uses noticeably less CPU on busy nodes and no longer reconfigures itself every time a pod starts or stops. Existing read positions are preserved, so no logs are re-read or missed.
  Disable `Single input` in the integration to keep one input per container. Agent also keeps one input per container, and logs why, when the input references a Kubernetes (or other dynamic provider) variable anywhere other than its id, its paths and the default annotation processors, for example in a condition or in a custom processor.
  
* Reduce CPU and memory churn when regenerating the component model. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Reuse rendered inputs across component model refreshes. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  Reduces CPU and memory usage during component model refreshes in large Kubernetes deployments.
  Rendered inputs are cached and reused when variables have not changed, and inputs are only
  rendered against the dynamic providers they actually reference. In a 100-pod cluster this
  cuts steady-state refresh time by ~8× and allocations by ~52×.
  
* Allow disabling default metadata processors individually per-output or globally. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  The four default beat metadata processors (add_host_metadata, add_cloud_metadata,
  add_docker_metadata, add_kubernetes_metadata) can now be disabled individually via
  agent.features.default_processors or per-output via default_processors in the output
  configuration (via Advanced YAML configuration in Fleet). Per-output settings can
  only further restrict the global set.
  
* Use a single glob filestream input for container logs in standalone Kubernetes manifests. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Use a single glob filestream input for container logs in the Helm chart by default. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  The elastic-agent Helm chart now collects container logs with a single filestream
  input using a glob path (`/var/log/containers/*.log`, or `/var/log/pods/*/*/*.log*` with
  `rotated_logs`) and enriches events with `add_kubernetes_metadata`, instead of one input
  per container. The new `kubernetes.containers.logs.single_input` value controls it and
  defaults to `true`. Set it to `false` to restore one input per container. The single input
  takes over the state of the previous per-container inputs, so logs are not re-ingested on
  upgrade. When `agent.presets.perNode.providers.kubernetes.namespace` is set, only the logs
  of that namespace are collected.
  
  The chart now fails to render with `single_input: true` if `kubernetes.containers.logs.vars`,
  `kubernetes.namespace` or `kubernetes.onboardingID` reference a dynamic provider variable
  (`${kubernetes.*}` or `${docker.*}`). Set `kubernetes.containers.logs.single_input` to `false`
  in that case.
  
* Enable service.profilesSupport feature gate for all executions. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  The `service.profilesSupport` feature gate can only be applied as a subprocess
  launch argument. When `profiling_otel` was added to a policy for an already-running
  fleet-managed agent, the manager was pushing the new config as a live update to the
  existing collector process, which had not been launched with the gate and would
  fatally reject the profiles pipeline. The gate is now enabled unconditionally at
  collector subprocess startup, so it no longer depends on the config present at
  launch time.
  
* Pass Elastic Agent information to beat receivers in the OTel runtime. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) [#53390](https://github.com/elastic/beats/issues/53390)
* Update Go to 1.26.9. [#17161](https://github.com/elastic/elastic-agent/pull/17161) 
* Update OTel Collector components to v0.163.0. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Size OTel Elasticsearch exporter queue consumers to one per connection plus one. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Support the Fleet RESTART action for DEB and RPM installations. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  The RESTART action previously required an agent installed with the install
  sub-command. It now only requires the agent to run under the control of the
  system supervisor, so agents installed from DEB or RPM packages (managed by
  systemd) can be restarted as well. The restart re-executes the agent process
  in place without touching the installation layout. Containers (where the agent
  runs as PID 1) and bare, non-supervised binaries remain excluded, and the
  UPGRADE action still requires the installed layout.
  
* Reduce the cost of OTel status updates for receivers that run many single-stream units, like Synthetics monitors. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  A status update decoded the input statuses of a receiver once per unit. When
  one receiver runs many units with one stream each, like Synthetics monitors
  with single_receiver, every status update was quadratic in the number of
  monitors: about 3.7s for 1000 monitors.
  
* Update OTel Collector components to v0.164.x. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Reduce the memory and CPU used to build the OTel collector configuration for policies with many inputs. [#17915](https://github.com/elastic/elastic-agent/pull/17915) 
* Update OTel Collector components to v0.165.x. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Reduce the CPU and memory used to check whether the OTel runtime supports a component. [#18061](https://github.com/elastic/elastic-agent/pull/18061) 


### Fixes [elastic-agent-9.6.0-fixes]


* Load the EDOT .NET plugin in kube-stack auto-instrumentation. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

* Verify the signature of Fleet RESTART actions in the agent. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) [#3367](https://github.com/elastic/elastic-agent/issues/3367)

  The Elastic Agent now verifies the signature of a received Fleet RESTART action before restarting. When tamper protection configures a signature validation key, a RESTART action with a missing or invalid signature is rejected and the agent is not restarted; when no key is configured an unsigned action is accepted as before. This mirrors the MIGRATE action handling.
  
* Bump npm to 12.2.1 and Node.js to 22.23.4 (24.22.1 on Wolfi) in the Elastic Agent complete Docker images to remove vulnerable undici copies. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Propagate all `agent.features` flags to Beat receivers. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) [#15437](https://github.com/elastic/elastic-agent/issues/15437)
* Agent no longer ACKs Fleet policy change when state store write fails. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) [#15126](https://github.com/elastic/elastic-agent/issues/15126)
* Fix drop path artifacts being overwritten during upgrade. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Suppress spurious warn log when live-install symlink is absent on a fresh volume. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Fix rollback cleaner permanently skipping cleanup on RPM/DEB installs due to absent live-install symlink. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Mark the elastic-agent-wolfi-complete image as complete. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Fix copy concurrency during agent installation to 4. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Fix OTel collector crash when all streams for a component are disabled. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Restore Heartbeat monitor state in OTel mode. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) [#16284](https://github.com/elastic/elastic-agent/issues/16284)
* Fix service runtime race that left Endpoint tamper-protected after upgrade. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Notify Endpoint of upgrade before symlink swap even when policy arrives after the upgrade action. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Fix Elasticsearch output parameters sending all data to the first host when running beats as OTel receivers. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  When an Elasticsearch output with several hosts set `parameters`, every exporter endpoint was replaced with the
  first host, so all data was sent to that host and the others were never used.
  
* Fix variables in Fleet policy inputs and outputs being resolved too early outside of the main agent process. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  When loading the full agent configuration, the Fleet policy was merged without protecting inputs and outputs
  from go-ucfg variable expansion. Variables referencing values present in the agent&#39;s own configuration
  (`agent.*`, `host.id`, `path.*`, `runtime.*`) were substituted as unquoted text before the transpiler
  evaluated them. This broke `elastic-agent uninstall`, `elastic-agent inspect`, and switching between
  privileged and unprivileged mode for policies using such variables, for example the
  `${agent.id} == &#39;&lt;id&gt;&#39;` input conditions that Synthetics private locations assign to agents.
  
* Disable rollback cleanup for unupgradable agents. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) [#16362](https://github.com/elastic/elastic-agent/issues/16362)
* Fleet client is rebuilt when only TLS/CA settings change in a policy. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  A policy change that only added or rotated a Fleet Server CA
  (`ssl.agent_certificate_authorities`) with the Fleet hosts list unchanged was
  silently ignored for already-enrolled agents, which kept trusting only their
  original enrollment CA. If Fleet Server then rotated its serving certificate
  to the new CA, those agents went offline with an x509 &#34;certificate signed by
  unknown authority&#34; error. The Fleet client is now rebuilt whenever the
  policy&#39;s TLS certificate or CAs change, even if the Fleet hosts stay the same.
  
* Fix EDOT collector hanging on shutdown when a component fails to start. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  The elasticmonitoring receiver waited on a channel that was only closed by the goroutine launched in `Start` causing it to hang on shutdown when a component failed to start.
  
* Fix agent retaining component states that no broadcaster subscriber can receive. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  The coordinator&#39;s state Broadcaster kept the last published values alive in its ring buffer even when no subscriber could still receive them. These values are now cleared, which lowers live heap for agents running many units.
  
* Fix Ironbank Dockerfile to restore elastic-otel-collector execute permission (0755) after broad 0666 chmod. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Fix slow status handling of OTel receivers that run many streams, which delayed policy changes by minutes. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Guard against malformed health status payload and nil event panic in OTel collector. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  Prevent runtime panics in Elastic Agent&#39;s OTel collector manager when receiving empty or malformed health status payloads lacking event data.
  
* Fix multi-valued `component.id` in Elastic Agent self-monitoring metrics. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Fix artifact downloader not using Fleet Server URI for PGP fallback. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Fix data race in the EDOT verifier receiver when emitting logs. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Report service component start failures as degraded, and as failed when they persist. [#17524](https://github.com/elastic/elastic-agent/pull/17524) [#16305](https://github.com/elastic/elastic-agent/issues/16305)
* Fix the otel collector rejecting its configuration when an input ID contains whitespace or symbols. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) [#17590](https://github.com/elastic/elastic-agent/issues/17590)
* Increase kube-stack cluster collector default memory limit to 256Mi. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Fix OTel collector startup delay caused by the Elasticsearch exporter version check. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) [#52437](https://github.com/open-telemetry/opentelemetry-collector-contrib/issues/52437)

  The Elasticsearch exporter in contrib v0.163.0 checks the Elasticsearch version at
  startup without sending credentials, and retries the 401 response until it times out
  for Beats based inputs which are configured to retry on 401 by default.
  
* Reduce memory used by the computed-config diagnostic for policies with many inputs. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  The computed-config diagnostic now encodes the rendered policy one input at a time.
  Encoding the whole policy in one call could get Elastic Agent OOM-killed while
  collecting diagnostics for very large policies, such as Synthetics private locations
  with thousands of monitors. The diagnostic output is unchanged.
  
* Fix components and units that are removed and quickly re-added by a policy change staying stopped until the agent restarts. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) [#17714](https://github.com/elastic/elastic-agent/issues/17714)
* Fix the EDOT collector keeping diagnostics hooks of stopped beat receivers in memory. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 

  The elastic_diagnostics extension kept every diagnostics hook a beat receiver registered, so each receiver restart on a config reload left the old receiver in memory and added duplicate files to diagnostics bundles. The extension now drops a component&#39;s hooks when the collector reports that it has stopped, and registering a hook again for the same receiver and file replaces the old one.
* Fix the timeout setting for Kafka output OAuth authentication when running in the OTel runtime. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Fix Kafka output not falling back to the process runtime when ssl.ca_sha256 is configured. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Fix elastic-agent logs failing on Windows before the event logs directory exists. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Fix component telemetry memory leak with partial config reload enabled. [#17877](https://github.com/elastic/elastic-agent/pull/17877) 
* Fix upgrade watcher double counting restarts. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) 
* Apply reader temporality and aggregation configuration to component-scoped internal telemetry metrics. [#17636](https://github.com/elastic/elastic-agent/pull/17636) [#18257](https://github.com/elastic/elastic-agent/pull/18257) [#18286](https://github.com/elastic/elastic-agent/pull/18286) [#18125](https://github.com/elastic/elastic-agent/pull/18125) [#18128](https://github.com/elastic/elastic-agent/pull/18128) [#18047](https://github.com/elastic/elastic-agent/issues/18047)

