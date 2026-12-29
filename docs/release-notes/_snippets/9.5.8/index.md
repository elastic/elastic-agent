## 9.5.8 [elastic-agent-release-notes-9.5.8]

_This release also includes: [Breaking changes](/release-notes/breaking-changes.md#elastic-agent-9.5.8-breaking-changes)._


### Features and enhancements [elastic-agent-9.5.8-features-enhancements]


* Allow configuring liveness, readiness and startup probes for presets in the Elastic Agent Helm chart. [#17895](https://github.com/elastic/elastic-agent/pull/17895) [#17894](https://github.com/elastic/elastic-agent/issues/17894)
* Update OTel Collector components to v0.166.0. [#18291](https://github.com/elastic/elastic-agent/pull/18291) 


### Fixes [elastic-agent-9.5.8-fixes]


* Override the saved `fleet.server.ssl` settings with the Fleet Server TLS environment variables in container mode, so that updated certificates take effect without re-enrolling. [#17854](https://github.com/elastic/elastic-agent/pull/17854) [#17357](https://github.com/elastic/elastic-agent/issues/17357)
* Fix a duplicate entry in the `.tar.gz` packages that broke extractors that reject duplicate entries. [#17916](https://github.com/elastic/elastic-agent/pull/17916)
* Raise the effective capabilities of subprocesses in container mode, so that Elastic Agent can enroll when it runs as a non-root user. [#17431](https://github.com/elastic/elastic-agent/pull/17431) [#16644](https://github.com/elastic/elastic-agent/issues/16644)

