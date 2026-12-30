# Network Gateway

The operator controls outbound traffic from each Workload. The
[Model Gateway](MODEL_GATEWAY.md) handles provider requests separately
on the host. Start with an [offline task](NATIVE_AGENT.md#try-a-task-without-a-model)
and enable networking only for a task that needs it.

## Controlled networking

Both profiles default to `--network disabled`. There is no unrestricted
mode. Keep repairs offline. To give a proxy-aware client access to an
operator-controlled site, add `--network controlled --allow-host site.example:443`
with the real approved hostname and port. Repeat `--allow-host` for up to
64 distinct entries. The operator chooses these grants before the first turn.

Use an exact ASCII DNS name and an explicit port. The gateway normalizes
hostnames to lowercase and rejects duplicates, wildcards, URLs and IP
literals. It checks the allowlist before DNS resolution.

## Connection handling

A controlled Workload sees only loopback and HTTP(S) proxy variables
pointing at `http://127.0.0.1:18080`. Clearing the environment cannot
create an external route. The trusted relay uses preconnected streams
to a unique host Unix socket. Its mount is removed before Guest exec.
The host validates the authority before lookup and rejects literals,
ambiguous names, local and nonpublic addresses, and mixed DNS answers.
It dials a checked address directly. A redirect needs a new authorized
request. An allowed endpoint can still receive project data or forward
traffic. CONNECT is opaque. The client must validate TLS certificates.

The relay and CONNECT tunnel forward a clean end of input with a write
half-close, including at exactly 4 MiB. The first excess byte is never
forwarded. The other direction can still deliver a response after EOF. Transfer
errors, timeouts and cancellation close both directions immediately.

Each Workload has 16 connection slots. Failed attempts also consume
slots. Each accepts one HTTP request or HTTPS CONNECT with a 16 KiB header
ceiling. Transfers have a 4 MiB limit per direction per connection, a
10-second setup bound and a 20-second idle bound. Task and Workload
deadlines also apply. Chunked request bodies and protocol upgrades are
unsupported. See [controlled egress](THREAT_MODEL.md#controlled-egress).

## Inspect a decision

Find `network_connection` events in the task's [audit log](NATIVE_AGENT.md#inspect-the-result).
Use the Workload and connection IDs to correlate decisions with a command.
The gateway records the decision, reason, outcome and duration. It can
also record an approved name, port, selected IP and byte counts. It omits
unapproved hostnames and raw request text.

## Testing the gateway

Run the local tests from the repository root. The test environment must
allow loopback and Unix sockets. The Linux Runtime tests also require
unprivileged `ptrace` of a child process.

```sh
go test ./internal/networkgateway ./internal/runtime/sandbox/linux
```

The [integration test](../internal/toolgateway/network_integration_test.go)
requires the [installed sandbox](NATIVE_AGENT.md#prepare-the-host) and
an operator-controlled HTTPS fixture reachable through the gateway.
Configure a valid TLS certificate and serve `agentguard-ok` followed by
a newline with status 200 at `/`. Export `AGENTGUARD_TEST_PROXY_TARGET`
as the approved `hostname:port` before running this test. An unset target
skips the test.

```sh
systemd-run --user --scope -p Delegate=yes -- sh scripts/test-integration.sh \
  -run '^TestControlledGatewayIntegration$' -timeout 5m
```
