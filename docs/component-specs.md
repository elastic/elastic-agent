# Spec files for agent-managed components

Spec files are YML files that describe the capabilities of a component and when / how to run it. They are used by Agent to convert a user-provided [policy](agent-policy.md) into a configured running process.

## Spec file layout

A spec file corresponds to a specific executable, which must be in the same directory and have the same name -- for example `filebeat.spec.yml` would correspond to the executable `filebeat`, or `filebeat.exe` on Windows. The configuration is broken into sections:

```yml
version: 2
inputs:
  - name: <input name 1>
    ...
  - name: <input name 2>
    ...
```

The `version` key must be present and must equal 2 (to distinguish from the older version 1 schema that is no longer supported).

`inputs` is a list of input types this component can run. Each configured input also has its own list of `outputs` that it supports, but the spec file only tracks the list of supported types, and the rest comes from the [Agent policy](agent-policy.md).

## Input configuration fields

### `name` (string, required)

The name of this input. This name must be unique for each platform, however two inputs that support different platforms can have the same name. This allows the configuration to vary between platforms.

### `aliases` (list of strings, input only)

Inputs may specify a list of alternate names that policies can use to refer to them. Any occurrence of these aliases in a policy configuration will be replaced with the value of `name`.

### `description` (string, required)

A short description of this input.

### `platforms` (list of strings, required)

The platforms this input supports. Must contain one or more of the following:
- `container/amd64`
- `container/arm64`
- `darwin/amd64`
- `darwin/arm64`
- `linux/amd64`
- `linux/arm64`
- `windows/amd64`

### `outputs` (list of strings)

The output types this input supports.

### `proxied_actions` (list of strings)

The action types that should be forwarded to the corresponding component. Currently these actions types are sent ("proxied") to the components in parallel. The agent action handler awaits for actions responses. If any of the proxied actions fail, the action is considered failed by the agent.  Initial application for this was forwarding the Agent actions such as UNENROLL and UPGRADE to Endpoint service as a part of the Agent/Endpoint tamper protection feature.

Example for Endpoint spec:
```
proxied_actions:
  - UNENROLL
  - UPGRADE
  - MIGRATE
```

### `ack_action_data.fields` (list of strings)

By default, when the agent acknowledges an `INPUT_ACTION` for this input it copies the action's `data` into the action result stored by Fleet. Inputs whose action data carries credentials (for example request headers) can restrict the copy to the listed top-level fields; every other field is dropped. An empty list drops all action data. The restriction applies to every ack for this input type, including acks for actions that fail before reaching the component.

Example for the `http_action` input, whose actions carry request parameters:
```
ack_action_data:
  fields:
    - space_id
    - input_id
    - action
```

### `require_signed_actions` (boolean)

If this is set to `true`, the agent only runs an `INPUT_ACTION` for this input if Kibana signed it. The agent verifies the signature with the signing key from its policy, checks that the signed action is for this agent and input type and hasn't expired, and passes the signed `data` to the component. Actions that fail verification, and all actions while the policy has no signing key, are acknowledged with an error and never reach the component. The default is `false`: signatures are not checked, and components can verify them on their own.

### `runtime.preventions`

The `runtime.preventions` field contains a list of [EQL conditions](https://www.elastic.co/guide/en/elasticsearch/reference/current/eql-syntax.html#eql-syntax-conditions) which should prevent the use of this input if any are true. Each prevention should include a `condition` in EQL syntax and a `message` that will be displayed if the condition prevents the use of a component.

Here are some example preventions taken from the Endpoint spec file:

```yml
runtime:
  preventions:
    - condition: ${runtime.arch} == 'arm64' and ${runtime.family} == 'redhat' and ${runtime.major} == '7'
      message: "No support for RHEL7 on arm64"
    - condition: ${user.root} == false
      message: "Elastic Agent must be running as root"
```

The variables that can be accessed by a condition are:

- `runtime.os`: the operating system, either `"windows"`, `"darwin"`, `"linux"`, or `"container"`.
- `runtime.arch`: the CPU architecture, either `"amd64"` or `"arm64"`.
- `runtime.native_arch`: the machine CPU architecture, either `"amd64"` or `"arm64"`.
- `runtime.platform`: a string combining the OS and architecture, e.g. `"windows/amd64"`, `"darwin/arm64"`.
- `runtime.family`: OS family, e.g. `"debian"`, `"redhat"`, `"windows"`, `"darwin"`
- `runtime.major`, `runtime.minor`: the operating system version.
- `user.root`: true if Agent is being run with root / administrator permissions.
- `install.in_default`: true if the Agent is installed in the default location or has been installed via deb or rpm.

### `command`

The `command` field determines how the component will be run. Inputs must include either `command` or `service`. `command` consists of the following subfields:

#### `command.args` (list of strings)

the command-line arguments to pass to this component when running it.

#### `command.env`

A list of environment variables to set when running this component. Each entry of the list consists of `name` and `value` pairs, for example:

```yml
command:
  ...
  env:
    - name: DEBUG
      value: "true"
    - name: ELASTICSEARCH_HOST
      value: "https://127.0.0.1:9200"
```

#### `command.timeouts`

The timeout duration for various actions performed on this component:

- `checkin`: Agent checkins
- `restart`: Restarting the component
- `stop`: Stopping the component

For example:

```yml
command:
  ...
  timeouts:
    checkin: 10s
    restart: 30s
```

#### `command.log`

Agent expects commands it runs to write their logs to standard output as lines of JSON. Each log event has certain standard data like log level and timestamp, however the keys for these values may vary between different programs. `command.log` specifies the meaning of JSON log events. It has the following subfields:

- `level_key`: the JSON key for the event's log level
- `time_key`: the JSON key for the event's timestamp
- `time_format`: The format used for log timestamps. This field uses the definitions from [Golang's time formatting support](https://pkg.go.dev/time#Time.Format), which consists of providing an example string in the target format. Example values: `Mon, 02 Jan 2006 15:04:05 -0700`, `Mon Jan _2 15:04:05 MST 2006`.
- `message_key`: the JSON key for the log message
- `ignore_keys`: a list of JSON keys that should be skipped when reading log events from this command

#### `restart_monitoring_period` (duration), `maximum_restarts_per_period` (integer)

Some components (particularly Beats) terminate when they receive a new configuration that can't be applied dynamically. Ordinarily, termination of a process that is supposed to be running is considered an error. These configuration flags prevent termination from being immediately reported as failure in the UI. Agent will only report a component as failed if it restarts more than `maximum_restarts_per_period` times within `restart_monitoring_period`.

### `service` (input only)

Inputs that are run as a system service (like Endpoint Security) can use `service` instead of `command` to indicate that Agent should install and uninstall the service and monitor it, but not manage its process directly. `service` consists of the following subfields:

#### `service.cport` (int, required)

The TCP port on localhost of the connection info server. The Agent hosts this server, and the service connects to it to obtain its connection information. Currently the Agent always uses the local socket from `service.csocket` instead, so `cport` is only a fallback.

#### `service.csocket` (string, required)

The name of the local socket the Agent's connection info server listens on, for example `.eaci.sock`. On Linux and macOS this is a unix socket at that path relative to the Agent's top directory (`path.top`), on Windows it is a named pipe.

#### `service.log.path` (string)

The path to this service's logs directory.

#### `service.operations`  (required)

`operations` gives instructions for performing three operations: `check`, `install`, and `uninstall`. Each of these operations has its own subconfiguration with the following fields:

- `args` (identical to `command.args`): the command-line arguments to pass for this operation
- `env` (identical to `command.env`): the environment variables to set for this operation
- `timeout`: the timeout duration for this operation.
- `non_fatal_exit_codes`: a list of exit codes that are not treated as a failure. Currently only the list on the `install` operation is used: if starting the service fails with one of these exit codes, the Agent logs a warning and keeps running instead of retrying the start.

For example:

```yml
operations:
  check:
    args:
      - "verify"
      - "--verbose"
    timeout: 30
  install:
    args:
      - "install"
    env:
      - name: DEBUG
        value: "true"
    timeout: 600
  uninstall:
    args:
      - "uninstall"
    timeout: 600
```

#### `service.timeouts.checkin`

The timeout duration for checkins with this component

#### `service.timeouts.start_failed_after`

How long start attempts can keep failing before the component is reported as failed instead of degraded. It is checked after each failed attempt, and the start is retried in both cases. Defaults to `5m`.
