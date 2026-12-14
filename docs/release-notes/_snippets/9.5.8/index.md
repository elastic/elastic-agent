## 9.5.8 [elastic-agent-release-notes-9.5.8]

_This release also includes: [Breaking changes](/release-notes/breaking-changes.md#elastic-agent-9.5.8-breaking-changes)._


### Features and enhancements [elastic-agent-9.5.8-features-enhancements]


* Allow liveness, readiness and startup probes on Helm chart agent presets. [#17895](https://github.com/elastic/elastic-agent/pull/17895) [#17894](https://github.com/elastic/elastic-agent/issues/17894)
* Update OTel Collector components to v0.166.0. [#18291](https://github.com/elastic/elastic-agent/pull/18291) 


### Fixes [elastic-agent-9.5.8-fixes]


* Override fleet.server.ssl settings from env vars in container mode. [#17854](https://github.com/elastic/elastic-agent/pull/17854) [#17357](https://github.com/elastic/elastic-agent/issues/17357)
* Fix duplicate entries in tar.gz and zip packages. [#17916](https://github.com/elastic/elastic-agent/pull/17916) 
* Raise effective capabilities for subprocesses in container mode. [#17431](https://github.com/elastic/elastic-agent/pull/17431) [#16644](https://github.com/elastic/elastic-agent/issues/16644)

