# gMSA test environment

Runs [`gmsa-test.ps1`](gmsa-test.ps1) on a Windows Server 2022 machine that is joined to
a throwaway Active Directory domain and can use a group Managed Service Account (gMSA).
Meant to develop and test [elastic-agent#18380](https://github.com/elastic/elastic-agent/issues/18380).

## Run it

Push your branch and create a build of the
[elastic-agent-gmsa-test](https://buildkite.com/elastic/elastic-agent-gmsa-test) pipeline for it
("New Build" in Buildkite). The pipeline never runs on its own, and each change needs a new build.

It packages the `windows/amd64` zip, creates a domain controller and a member server, runs the
script on the member and deletes both machines. The script output is in the job log, and it is
attached to the build with everything else the script writes to `-OutputDir`.

## `gmsa-test.ps1`

Runs once, as `SYSTEM` (local administrator, not a domain user), with Windows PowerShell 5.1,
after `Test-ADServiceAccount` returns true.

| Parameter | Value |
|---|---|
| `-AgentDir` | Unpacked agent package, the folder with `elastic-agent.exe` |
| `-PayloadDir` | Files downloaded from the job, see `prepare.sh` |
| `-OutputDir` | Anything written here is attached to the build |
| `-GmsaName` | `EAGMSA\svc-eagmsa$`, the gMSA this machine can use |
| `-DeniedGmsaName` | `EAGMSA\svc-eadenied$`, a gMSA this machine is not allowed to use |
| `-DomainUser` | `EAGMSA\eaplainuser`, a domain user without admin rights |
| `-DomainPassword` | Password of `-DomainUser`, new on each run |

- The build passes only if the script ends with exit code 0. A `throw` or a parse error fails it.
- A script without its own `exit` returns the exit code of the last native command it ran. If
  that command was expected to fail, end with `exit 0`.
- It has 30 minutes.
- It must not reboot the machine: that fails the build.
- The member has no Go, repository or external IP.
- Keep the file ASCII: PowerShell 5.1 misreads UTF-8 without a byte order mark.
- The machine is disposable, but the output is not private: do not print secrets.

## `prepare.sh` and the integration tests

If `prepare.sh` exists in this folder, the job runs `bash prepare.sh <payload-dir>` from
the repository root before creating the machines. Files it puts in `<payload-dir>` are in
`-PayloadDir` on the member. If `prepare.sh` fails, the build fails.

The shipped `prepare.sh` adds `integration.tar`, which the `gmsa-test-binary` step builds with
`build-test-binary.sh`: the Windows binary of the integration tests in
[`install_gmsa_windows_test.go`](../../../testing/integration/ess/install_gmsa_windows_test.go)
and the files it reads at run time. It is built in its own step because compiling it needs a
large machine.

`gmsa-test.ps1` checks the gMSA, then runs those tests as the pipeline's integration tests do:
it puts the package in `AGENT_BUILD_DIR` with its checksum and passes the accounts in
`TEST_GMSA_ACCOUNT`, `TEST_GMSA_DENIED_ACCOUNT`, `TEST_DOMAIN_ACCOUNT` and
`TEST_DOMAIN_ACCOUNT_PASSWORD`. A test that skips itself fails the build. The test output is in
`integration-tests.log`.

To run other Go tests there, build them in `build-test-binary.sh` the same way.

## Changing the environment

`run.sh` creates the machines, `dc-startup.ps1` and `member-startup.ps1` configure them.
`run_test.sh` tests `run.sh` without creating anything in GCP. Access to the GCP project is
granted in [oblt-infra](https://github.com/elastic/oblt-infra/tree/main/conf/resources/repos/elastic-agent).
