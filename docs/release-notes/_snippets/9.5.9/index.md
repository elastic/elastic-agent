## 9.5.9 [elastic-agent-release-notes-9.5.9]

### Features and enhancements [elastic-agent-9.5.9-features-enhancements]


* Update Node.js to 26.15.0 and npm to 12.2.3 in the complete Elastic Agent Docker images. [#18503](https://github.com/elastic/elastic-agent/pull/18503)


### Fixes [elastic-agent-9.5.9-fixes]


* Fix a data race in the EDOT verifier receiver when emitting logs. [#17322](https://github.com/elastic/elastic-agent/pull/17322)
* Fix shell completion for the `elastic-agent` command on Linux and stop splitting quoted values with spaces, such as tags, into separate arguments. [#18559](https://github.com/elastic/elastic-agent/pull/18559) [#18558](https://github.com/elastic/elastic-agent/issues/18558)
