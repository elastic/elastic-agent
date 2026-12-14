## 9.5.8 [elastic-agent-release-notes-9.5.8]

_This release also includes: [Breaking changes](/release-notes/breaking-changes.md#elastic-agent-9.5.8-breaking-changes)._


### Features and enhancements [elastic-agent-9.5.8-features-enhancements]


* Allow liveness, readiness and startup probes on Helm chart agent presets. [#18362](https://github.com/elastic/elastic-agent/pull/18362) [#18520](https://github.com/elastic/elastic-agent/pull/18520) 
* Update OTel Collector components to v0.166.0. [#18362](https://github.com/elastic/elastic-agent/pull/18362) [#18520](https://github.com/elastic/elastic-agent/pull/18520) 


### Fixes [elastic-agent-9.5.8-fixes]


* Override fleet.server.ssl settings from env vars in container mode. [#18362](https://github.com/elastic/elastic-agent/pull/18362) [#18520](https://github.com/elastic/elastic-agent/pull/18520) 
* Fix duplicate entries in tar.gz and zip packages. [#17916](https://github.com/elastic/elastic-agent/pull/17916) 
* Raise effective capabilities for subprocesses in container mode. [#18362](https://github.com/elastic/elastic-agent/pull/18362) [#18520](https://github.com/elastic/elastic-agent/pull/18520) 

