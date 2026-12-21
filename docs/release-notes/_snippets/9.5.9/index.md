## 9.5.9 [elastic-agent-release-notes-9.5.9]





### Fixes [elastic-agent-9.5.9-fixes]


* Fix data race in the EDOT verifier receiver when emitting logs. [#17322](https://github.com/elastic/elastic-agent/pull/17322) [#17774](https://github.com/elastic/elastic-agent/pull/17774) [#17966](https://github.com/elastic/elastic-agent/pull/17966) [#18520](https://github.com/elastic/elastic-agent/pull/18520) [#17596](https://github.com/elastic/elastic-agent/pull/17596) [#18650](https://github.com/elastic/elastic-agent/pull/18650) 
* Fix argument handling of the elastic-agent command on Linux. [#17774](https://github.com/elastic/elastic-agent/pull/17774) [#17966](https://github.com/elastic/elastic-agent/pull/17966) [#18559](https://github.com/elastic/elastic-agent/pull/18559) [#17596](https://github.com/elastic/elastic-agent/pull/17596) [#18650](https://github.com/elastic/elastic-agent/pull/18650) [#18558](https://github.com/elastic/elastic-agent/issues/18558)

  On Linux, shell completion for the elastic-agent command now works and quoted values with spaces, such as tags, are no longer split into separate arguments.

