## 9.5.7+build202611302114 [elastic-agent-release-notes-9.5.7+build202611302114]

:::{note}
This is an independent Elastic Agent release. Independent Elastic Agent releases deliver critical fixes and updates for Elastic Agent and Elastic Defend independently of a full Elastic Stack release. Read more in [Elastic Agent release process](docs-content://reference/fleet/fleet-agent-release-process.md).
:::


### Features and enhancements [elastic-agent-9.5.7+build202611302114-features-enhancements]

* The Elastic Defend `get-file` response action can now collect many files into one archive on Linux, macOS, and Windows. Use `*` and `?` in any part of a path, and `**` as the last part. For example, `dir/*` collects the files in a folder, and `dir/**` collects all files below it. You can also give a list of up to 100 paths. The archive contains a `manifest.json` file that gives the collection details and the status of each file.
* Add a `--force` option to the Elastic Defend `get-file` response action on Windows. It lets Elastic Defend collect files that are locked by the operating system, such as registry hives and some event logs. A file that cannot be read in full is reported as locked, and is never uploaded as if it were complete.
* The Elastic Defend `get-file` response action now calculates the SHA-256 and the size from the bytes that it stores in the zip, for files of all sizes. On Linux and macOS, the action now collects a file that grows during the collection.
* The Elastic Defend `get-file` response action result now includes `zip_sha256`, the SHA-256 of the uploaded zip. With it, you can verify the downloaded archive.
* On macOS and Windows, the Elastic Defend `get-file` response action no longer downloads a file that is only in cloud storage, such as iCloud Drive or OneDrive. The action returns the error `ra_get-file_error_cloud-only` instead. Download the file on the host, then run the action again.


### Fixes [elastic-agent-9.5.7+build202611302114-fixes]

* Fix Elastic Defend reporting Linux process start times that were too early by the time that the host was in suspend. This also fixes `kill_process` failures with "Timestamp mismatch" after a suspend, and Session View trees that showed processes before they started.
* Improve TLS certificate validation for Elastic Defend Logstash outputs.
* Stop Elastic Defend from logging the per-document info message `Failed to resolve default topic, using fallback` when the Kafka output topic is a template.
* Fix Linux filesystem monitoring reliability in Elastic Defend across additional mount configurations.
* Fix Elastic Defend not treating the descendants of a trusted ancestor as trusted on Windows, and losing track of the start time of processes trusted through a trusted ancestor on Linux and macOS.
* Reduce delays in Elastic Defend Kafka outputs while a Kafka broker is unreachable.
* Fix Elastic Defend missing some descendants of a process, or acting on processes outside the tree, when terminating a process tree.
* Fix a crash in Elastic Defend on Windows that could occur with debug logging enabled when ransomware protection detected a modified canary file.
* Improve the accuracy of file hashes in Elastic Defend malware alerts on Linux.
* Fix Elastic Defend reporting incorrect file paths in some Linux events.
* Fix a small memory leak when Elastic Defend collects disk image metadata on macOS.
* Fix Elastic Defend dropping documents that Elasticsearch rejected with a temporary server error in a bulk response. Elastic Defend now retries them.
* Fix Elastic Defend occasionally accepting incorrect JSON.
* Fix Elastic Defend dropping queued events and alerts during uninstall when the host had recently reconnected after a long offline period. Elastic Defend now retries the output connection immediately on uninstall.
