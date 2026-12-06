# EasyTier Domain Context

## Module layers

Core dependencies are checked by `script/check-core-layering.py`. Within the
lower layers, sockets depend on packet and foundation, and host connectors use
sockets and tunnels. Peer routing and connection establishment are separate
domains above RPC. Listeners compose protocol upgrades. Gateways use peers
and listeners. The instance assembles these services with the process runtime.
The checker also rejects cycles between child modules of peers, connectivity and
gateway. To run it locally, install `script/core-layering-requirements.txt`
in a Python 3.9+ environment.

`easytier-core` builds an rlib. The management crate depends on Core and
registers read-only, full or bound-instance RPCs. The WASI guest crate
implements the imported host capabilities and exports the guest ABI. Its
browser configuration target exposes the form conversion functions to
wasm-bindgen. The two builds select their entry points by target and feature.

## Instance composition and host API

`instance::CoreInstance` owns the lifecycle lock, the packet plane, and the shared
configuration store. Its connectivity runtime owns inbound listeners, dialers,
and hole punching. Its gateway runtime owns DHCP, packet proxies, portal
sessions, and forwarding services. Packet proxy, wrapped transport, smoltcp
gateways and portal wiring live under `instance/gateway/`. Each service owns
its enabled and disabled assembly. DHCP, proxy CIDR monitoring and the public
IPv6 provider implement the same lifecycle at the service boundary in either
build. Disabled service fields occupy zero bytes in the runtime. Lifecycle orchestration
starts listeners
before peers, prepares host resources before starting gateways, and waits for
route withdrawal before tearing down transports. A stopped instance is single-use.

`host::connector` defines the host capabilities for manual connections, direct
connections and TCP hole punching. `tunnel::protocol` maps URL schemes to
transport types and default ports.

Hosts create `CoreHostAdapters`, supply transport policy and discovery through
`adapters.connectivity`, optionally inject a `HostAeadFactory` through
`adapters.aead_factory` (for example WASI host-offloaded AEAD, keeping Core free
of `unsafe` and WASI FFI outside `foundation/time/`), and configure optional
gateway engines through `adapters.gateway`. A full-connectivity instance uses
the same injected STUN mapper for peer announcements and socket mapping. The
default mapper uses the host's DNS and socket implementation. `CoreInstance`
exposes construction (`new`/`from_toml`), lifecycle (`start`/`stop`/`wait`/
`state`/`is_ready`/`latest_error`), core runtime entrypoints (`packet_plane`/
`accept_peer_tunnel`/`update_runtime_config`/`apply_config_patch`), and
zero-allocation domain subviews (`connectors()`, `credentials()`,
`diagnostics()`, `data_plane()`). Construction, startup and runtime config
updates return structured `InstanceError` values.

The concrete peer manager stays inside the crate. `config::peers::PeerNetworkConfig`
describes its inputs. Read-only node and connection snapshots live in `peers`.
Connectivity declares its peer capabilities in `connectivity::peer`.
Implementations in `instance::adapters::connectivity` translate these operations
to route snapshots, authenticated tunnel admission and network-scoped RPC.
The portal requests attached sessions through its own network interface.
The packet module owns strict IP datagram validation used by both the host
packet plane and the outbound peer router.

Peer admission, inbound delivery, outbound routing, maintenance, policy updates
and snapshot queries have separate peer manager implementations. The OSPF
directory separates synchronized records, protocol exchange, the per-neighbor
session, session management and the route interface. Peer and NIC filters own
registrations in `peers::pipeline`; inbound streams use `TunnelFilterChain` and
`BudgetedFilterStream` (with a bounded 64-poll budget), and local ingress
workers share packet delivery through `peers::local_delivery::LocalDeliveryWorker`.
Production clocks go through `foundation::time` and short synchronous critical
sections use `parking_lot`. `TomlConfig` provides direct inherent methods (the
single-implementation `ConfigLoader` trait has been removed) while
`CoreRuntimeConfigStore` remains the single runtime snapshot authority.
`apply_config_patch` batches contiguous pure-config sections into one
validation and persistence pass while preserving resource-reservation rollback
for port forwards, VPN portal clients, and managed credentials.

Each peer network owns a `CorePeerContext` that assembles its configuration,
trust, traffic counters, rate limiters and events. `PeerSettings` reads the
published immutable configuration version and combines it with live STUN,
public IPv6 and relay preferences. Inbound and outbound packet workers hold
only this configuration view. The connection pinger holds the traffic
counters. A peer publishes changes through `CoreEventSink`; the network
sends peer notifications to its routing subscribers before notifying the host.

### Implementation crates and packet ownership

Workspace libraries live under `libs/`. Core enables `easytier-discovery` and
`easytier-smoltcp` through `endpoint-discovery` and `proxy-smoltcp-stack`.
All three libraries build without depending on Core or its protobuf messages.

| Crate | Responsibility | Interface used by Core |
| --- | --- | --- |
| `easytier-utils` | Shared concurrent collections and expiry | Typed maps and sets |
| `easytier-discovery` | TXT/SRV endpoint selection and one HTTP(S) discovery request | Borrowed request metadata, a connected byte stream or a record lookup |
| `easytier-smoltcp` | IP device, socket buffers, TCP/UDP sockets and asynchronous polling | Owned ingress buffers, an egress channel and a resettable timer |

Core applies host DNS and dial policies, follows redirects, and controls the
lifecycle of each instance. The smoltcp adapter supplies the WASI scheduling
domain's timer. A packet proxy registers its filter through a registration
handle and takes ownership of the packet it forwards. Ordinary UDP forwarding
can lend the socket a view into that packet's storage. The smoltcp device
takes the original ingress buffer, including its payload offset. Its transmit
side allocates the packet encoded by the stack.

The TCP proxy holds `PeerPacketIo` directly. The UDP and ICMP proxies use the
datagram and filter registration capabilities declared in `gateway/proxy/peer.rs`.
Their adapters share the same packet I/O. The packet proxy owns the derived
CIDR lookup table when built. The portal keeps client sessions, cancellation and counters in
Core and accesses attached peers through `PortalPeerSession`.
The management package owns service registration and clients. Its
`management-server` feature selects the web client, JSON-RPC and Core host
capabilities. Its `management` feature also selects VPN portal and extended
Core services. Core owns configuration writes, credential state and the RPC
service registry. The WASI guest selects bound-instance registration when
management RPC is enabled. The instance owns
configuration patch serialization, persistence ordering, service reservation and
credential notifications. Callers use `CoreInstance::apply_config_patch`.
`instance::manager::InstanceManager` owns the process-level instance map.

### Management and WASI extraction trial

Compiling a trial workspace with both modules moved out of Core revealed
33 diagnostics in the full management build and four in the minimal WASI
build. Management needs a complete configuration patch operation, running
instance lookups and state-change observation. The guest needs the socket
operation driver, virtual clock and encoded RPC session. The browser config
generator also consumes the Core cdylib for wasm-bindgen exports.

## Operation broker

An operation broker owns the lifecycle of asynchronous work submitted by an
external caller to core. It allocates opaque operation IDs, arbitrates
completion, cancellation, and disposal, retains terminal outcomes, and
publishes a batch-drainable completion queue.

The broker does not interpret operation kinds, outcomes, resources, wire
formats, or domain errors. Each domain Module owns those semantics and composes
the broker under the same lock as any state that must change atomically with an
operation transition.

Host capability operations use a separate seam. They turn Host readiness into
Rust task wakeups and do not share the caller-to-core broker state machine.

## Credential grant

A credential grant contains the authorization constraints shared by generated,
imported, managed, and attached-peer credentials: ACL groups, relay permission,
allowed proxy CIDRs, and whether concurrent reuse is allowed. It does not own
credential identity, key material, lifetime, persistence, or runtime ownership.
Each credential intake path normalizes the grant before installing it.

## Peer Relay advertisement

A platform peer may prefer an eligible directly connected credential relay by
omitting covered credential-leaf edges from only its own advertised OSPF
connection row. Its local route calculation still uses the complete physical
adjacency so direct-destination fallback remains available. Other peers'
source-owned rows and versions are never rewritten, cached for promotion, or
otherwise changed by this projection.

Before a graceful Instance stop, the owner publishes a new-version empty
connection row while keeping its physical adjacencies available for route
synchronization. It waits for the current direct route Sessions to acknowledge
that withdrawal up to a bounded deadline, then continues shutdown. Abrupt
process loss cannot publish this withdrawal and retains the normal route
expiry behavior.

Relay eligibility comes from the transport-authenticated credential identity
and grant, not self-reported route metadata. The advertisement Module does not
support changing a credential's relay permission in place; such a permission
change is a credential revocation and new authenticated Session.

## Attached peer

An attached peer is an ordinary `PeerManagerCore` connected to another
`PeerManagerCore` through an authenticated in-process transport. Each
authenticated portal client owns one complete peer manager. The managers are
protocol peers; `attached` describes only the local transport and its trusted
ingress provenance, not a parent/child peer role.

An attached peer owns one complete IPv4 CIDR (for example `10.144.0.5/16`).
Its address and advertised network are independent of the network manager's
own static or DHCP address. A VPN portal derives the attached peer route and
the external client's allowed network from that single CIDR; it does not infer
either value from the portal-hosting instance.

An external portal client uses that same IPv4 address on its native tunnel
interface. The portal validates the source address and forwards IPv4 packets
unchanged between the native tunnel and the attached peer; it does not assign
a second tunnel-only address or perform address translation.

Each manager owns its ACL execution state, route service, RPC endpoint, secure
sessions, packet processing, and lifecycle. Portal code supplies raw packets
and peer configuration but does not build, reload, or coordinate ACL filters.

When the network manager uses Secure Mode, an attached peer authenticates as a
credential peer. Its portal-owned, in-memory credential grant carries ACL
groups and is revoked with the attached runtime; the peer never receives the
network secret or ACL group secrets. A non-Secure-Mode network retains the
legacy admin-attached identity for compatibility. A credential peer cannot host
a portal because it cannot issue credential grants. Each live portal Session
owns a fresh attached-peer identity, while the external client key remains
stable across Sessions; a replacement Session must never reuse the previous
non-reusable credential identity.

## Compact compatibility Host

A compact compatibility Host retains accepted values in the authoritative TOML
model for management readback, while the shared host-aware normalization path
omits capabilities that the compact runtime cannot execute. Omitted settings
are silent no-ops and must not be advertised as live network capabilities.

## Embedded logging

Logging belongs to the WASI runtime, which installs its subscriber at module
startup. The independent logger ABI and process-level `LoggerRpc` control
the same module-wide level, including before any Instance exists. Instance
configuration and lifecycle never initialize or reset logging. The Host owns
the output sink through WASI stdout; output errors do not interrupt Core.

## Web compatibility Host

The Web compatibility Host runs the portable EasyTier guest in JavaScript
runtimes that provide WebAssembly JSPI. Its shared runtime Module owns guest
lifecycle, Host capability operations, data-plane resources, and WebSocket
message handling. Browser and Cloudflare Adapters own only the platform-specific
way that WebSockets are dialed or accepted and the matching guest artifact.

The Browser Adapter is an outbound-only EasyTier instance with a smoltcp TCP
data plane. The Cloudflare Adapter is an inbound-only relay hosted by one named
Durable Object. Their public configuration exposes only capabilities each Host
can execute; guest ABI details and serialized TOML remain internal.

## UDP FEC

The `peers/conn/fec` Module owns optional connection-local erasure recovery
for native UDP. Its Interface is the existing handshake feature and the
`enable_udp_fec` flag; either endpoint can request bidirectional protection
when both support it. KCP and QUIC proxy packets require their respective
`enable_udp_fec_kcp` and `enable_udp_fec_quic` flags. Its I/O Adapter encodes
after the existing send filters and restores before the receive filters.
The Module owns a bounded sliding coding window, batch deadlines, incremental
decoding and delivery deduplication. Independent FEC frames share the byte-8
discriminator position with ordinary peer packets; ordinary packet types
must stay below 64. UDP sessions remain ordinary transports.
The Implementation neither interprets inner traffic nor introduces feedback,
congestion actions or an independent security protocol.
Performance validation separates erasure recovery from congestion: the
2026-10-29 diagnosis traced TCP variance to pre-rate bursts overflowing a
128-packet queue. Test-side pacing removed queue loss without changing FEC,
but does not establish product pacing policy or replace the failed A/B gate.
Follow-up TUN/UDP accounting found the largest burst already present at TUN;
the sender path spread it out. This does not isolate receiver recovery or
ACK feedback, and does not justify changing the coding or repair trigger.

## Web configuration consumers

Central network management and an external Console are alternative consumers
of `ClientManager`. An external webhook selects Console mode; otherwise the
central service registers devices through an in-process webhook handler and
publishes each device's complete compiled configuration through the existing
Full reconcile API. `ClientManager` owns persistence, offline replay, and
runtime reconciliation without knowing central network business state.

The central service owns network intent, device registration and bans, and
Gateway runtimes. Central HTTP mutations and direct public configuration writes
share its mutation lock so ownership checks cannot race with enrollment.
Internal Console APIs retain their upstream behavior and central routes and
publication workers are disabled in Console mode.

Device deletion uses the upstream disconnect semantics: an already in-flight
validation may register the device again. A persisted ban rejects subsequent
validations. Deletion does not introduce device generations or session fences.
