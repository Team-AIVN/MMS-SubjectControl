# Maritime Messaging Service (MMS)

This is an implementation of the Maritime Messaging Service - One of the three core components in
the [Maritime Connectivity Platform (MCP)](https://maritimeconnectivity.net/mcp-documents/). It is under the Apache 2.0
License.

The following sections describe how to set up the router and edge router components of the MMS. Note that the setting up
MMS over VDES is not covered by this guide.

For instructions on how to set up an MMS Agent, read [here](#setting-up-an-mms-agent)

**DISCLAIMER:** This code is provided "as is" and without warranties of any kind, either express or implied. It is a
work in progress and may contain bugs, errors, or inconsistencies that could cause system failures or discrepancies in
data. By using this code, you acknowledge and agree that you do so at your own risk. The developers make no guarantees
regarding the functionality, reliability, or safety of the code, and will not be liable for any damages or losses
incurred from its use.

## Prerequisites

* Go version 1.26 or higher
* GCC to compile SQLite

## Build

A Makefile has been provided in the root directory.

* Build all targets at once with: `make all`
* All executables will be placed in the `/bin` directory
* *Alternatively navigate to each directory in turn, and build the executables independently
  using `go build <target.go>`*

## Configurations

### Certificates (Required for TLS)

The proper certificates are required for router and edgerouter operation with TLS. Note that the MMS protocol
specification mandates the use TLS for the connections between components.

#### Edgerouter certificates:

* An MCP certificate containing the Edgerouter MRN, including the private key
* A TLS certificate, including the private key

#### Router certificates

* A private key for libp2p for known router identities within
  the [libp2p](https://docs.libp2p.io/concepts/fundamentals/protocols/) router p2p-network.
* A TLS certificate, including the private key

### Beacons

A `beacons.txt` file has been provided as a convenience for bootstrapping a libp2p-network. When starting an MMS router,
it will attempt to
connect to router identities specified in the `beacons.txt`

* Example `/ip4/127.0.0.1/udp/27000/quic-v1/p2p/QmcUKyMuepvXqZhpMSBP59KKBymRNstk41qGMPj38QStfx` specifies a localhost
  router, listening on the QUIC protocol on UDP port 27000. It has the libp2p-identity
  `QmcUKyMuepvXqZhpMSBP59KKBymRNstk41qGMPj38QStfx`, which is derived from the private key.

### Calculating a key id

A small utility is provided to simplify calculating the key id for `beacons.txt`:

* `./bin/genkey -privkey path/to/private/key.pem`

## How to run

### Edgerouter

The followings flags can be provided to the MMS edgerouter. Note that not specifying the proper certificates imposes
restrictions on the allowed operations.

#### Flags

* `raddr`  The websocket URL of the Router to connect to.
* `port` The port number that this edgerouter should listen on. Agents shall use this port to connect to the edgerouter.
* `mrn` The MRN of this Edge Router
* `client-cert` Path to the edgerouter's MCP-certificate
* `client-cert-key` Path to the MCP-certificate private key
* `cert-path` Path to the edgerouter's TLS-certificate. **Does not have to be an MCP-certificate. In many cases it will
  be from a trusted TLS-ca, such as Let's Encrypt**
* `cert-key-path` Path to the TLS-certificate private key
* `client-ca` Path to a file containing a list of client CAs that can connect to this Edge Router. This is necessary for
  proper validation of client (Agent) certificates
* `tlsca` Path to a file containing trusted TLS CA certificates to use when connecting to the Router. If not set, the
  system CA store is used.
* `l` Location of the actual instance in ISO 3166 country code format. This is to be used for monitoring.
* `i` Allow insecure TLS, i.e. no validation of CA.
* `d` Debug statements are printed
* `prometheus-port` The port number for the Prometheus metrics server. Defaults to `2112`.
* `health-port` The port number for the plaintext health check server, exposing a `/health` endpoint. Defaults to
  `8889`.
* `skip-revocation-check` Allow client certificates that do not have OCSP or CRL endpoints for revocation checking.
* `db` Path to the local SQLite persistence database. Defaults to `edgerouter.db`. Set to an empty string to disable
  persistence.

* `subject-control` Base URL (https) of a subject control service. When set, the edgerouter keeps a WebSocket open to
  the service and asks it whether an Agent may publish or subscribe to a subject. See [Subject control](#subject-control). Not set by default.

#### Subject control

Without `-subject-control` the edgerouter behaves as before: every authenticated Agent may publish to any subject and
anyone may subscribe to any subject.

With `-subject-control https://<host>:<port>`:

* A subject subscription and a subject-cast message are let through only when the service allows them. A denial, an
  error and an unreachable service all refuse the request. The Agent receives the standard MMTP `ERROR` response.
* A subject or an Agent MRN that the service would not look up is refused without asking: one of more than 512
  characters, or with a NUL character in it.
* Agents that connect without authenticating cannot subscribe to subjects.
* Directly addressed messages (to recipient MRNs) and direct-message subscriptions are not affected.
* The edgerouter keeps one WebSocket open to the service and holds the service's allowlist of subject patterns in
  memory. A subject on the allowlist needs no request to the service. The last list received stays in use while the
  service is unreachable, for as long as the service said it may (`stale_if_error_sec`).

The edgerouter connects to `wss://<host>:<port>/v1/stream`, authenticating with its own MCP certificate
(`-client-cert`), and exchanges JSON text messages on that connection:

| Direction | Message | Meaning |
|---|---|---|
| edgerouter &rarr; service | `{"type":"decision","id":7,"mrn":"<agent MRN>","subject":"<subject>","action":"PUB"}` | Asks for a decision. `action` is `PUB` or `SUB`. |
| service &rarr; edgerouter | `{"type":"decision","id":7,"decision":"ALLOW","ttl_ms":3600000}` | Only `ALLOW` lets the request through. `ttl_ms` is how long the answer may be used without asking again. |
| service &rarr; edgerouter | `{"type":"decision","id":7,"error":"..."}` | No answer could be given. The request is refused. |
| service &rarr; edgerouter | `{"type":"allowlist","entries":[{"pattern":"<RE2 regular expression>","actions":["PUB","SUB"]}],"stale_if_error_sec":86400}` | The whole allowlist. Sent when the connection opens and whenever it may have changed. A pattern must match the whole subject. |
| service &rarr; edgerouter | `{"type":"permission","mrn":"<agent MRN>","subject":"<subject>"}` | The permission of this pair changed. What was remembered about it is forgotten. |

Things to know:

* `-subject-control` requires `-client-cert` and `-client-cert-key`, and cannot be combined with `-i`. The service's
  TLS certificate is verified against `-tlsca` (or the system CA store). The value stays an `https://` base URL.
* The service has to offer `/v1/stream`. Against a service without it the edgerouter never connects and refuses every
  subject request.
* An `ALLOW` to publish is remembered for its `ttl_ms`, so an Agent that keeps publishing to the same subject is asked
  about once and not for every message. A Subscribe always asks. The service decides how long that is (a day by default, less when the permission
  ends sooner). It is forgotten earlier when the service says that the pair's permission changed, with every
  `allowlist` message, and when the connection is lost. A `DENY` is never remembered. A connection that died silently
  is noticed within about 40 seconds (a ping every 30, then ten seconds in which neither a pong nor any other message
  arrives); until then what is remembered is used. A service that is only slow keeps its connection.
* Changes are pushed, so asking again is only a safety net: each subscription that is not on the allowlist is asked
  about once per `ttl_ms`, a day by default. A lost connection is dialled again after one second, then after twice as long each
  time, up to 30 seconds. While there is no connection every decision is refused; only allowlisted subjects pass.
* The allowlist has no age limit while the connection is up. An entry that was removed without the service announcing
  it, by a change made directly in its database or through a second instance of the service, stays in use until the
  connection is opened again. Restart the service after such a change.
* The Agent MRN is sent in lowercase, because the edgerouter lowercases it when the Agent connects.
* A subscribe permission means the Agent may *be* subscribed, not only that it may subscribe. The edgerouter asks about
  an existing subject subscription again, and drops it when the service denies it:
  * right away when the service says that the permission changed (`permission`), and once more 30 seconds later, which
    catches a subscription that was being let in while the change was announced,
  * when the `ttl_ms` of the answer that allowed it is over, which is when its permission ends or after a day,
    whichever comes first, but not sooner than 30 seconds after the answer, so that a Subscribe it let in is a
    subscription by then,
  * every subscription after each `allowlist` message, which includes every new connection, and once more 30 seconds
    later for the same reason,
  * and when an Agent resumes its session with a reconnect token.

  Only an explicit `DENY` drops a subscription; while the service gives no answer, existing subscriptions stay, and
  the edgerouter asks again 30 seconds later. It does the same when a denied subscription could not be dropped, and
  when a `permission` or `allowlist` message arrived before the `DENY` did, as that answer may be from before the change.
* An Agent is not told that its subscription was dropped, as MMTP has no message for it.
* Subscriptions made anonymously before subject control was switched on are dropped at the first check.
* After each `allowlist` message, one decision is asked per subscription that is not on the allowlist.

#### Usage example

`./edgerouter -raddr "wss://127.0.0.1:8080" -port 7000 -client-cert cc.pem -client-cert-key ccpk.pem -cert-path tls.crt -cert-key-path tlspk.key -client-ca ca-chain.pem -mrn urn:mrn:mcp:device:mcc-test:testedgerouter -l "SWE"`

#### Note:

It is perfectly fine to start the edgerouter, without the router at `-raddr` running. The edgerouter will continuously
probe the router, and establish a connection once possible.

### Router

The followings flags can be provided to the MMS router. Note that not specifying the proper certificates imposes
restrictions on the allowed operations.

#### Flags

* `port` The port number that this router should listen on. Edgerouters shall use this port to connect to the router. '
* `libp2p-port` The libp2p port exposed by this router to the MMS router network for UDP/QUIC
* `libp2p-tcp-port` The TCP port for libp2p. Defaults to the same as `libp2p-port` if not set.
* `privkey` Path to a file containing a private key for use within libp2p. If none is provided, a new private key will
  be generated every time the program is run. To uniquely identify a router and connect to that router (through the
  `beacons.txt`) configuration, a key must be provided.
* `cert-path` Path to the router's TLS-certificate. **Does not have to be an MCP-certificate. In many cases it will be
  from a trusted TLS-ca, such as Let's Encrypt**
* `cert-key-path` Path to the TLS-certificate private key
* `client-ca` Path to a file containing a list of client CAs that can connect to this router. This is necessary for
  proper validation of client (edgerouter) certificates
* `d` Debug statements are printed
* `beacons` Path to a file containing known routers that this router can use to connect to the libp2p network. If not
  set the router will search for a `beacons.txt` file in its own directory.
* `l` Location of the actual instance in ISO 3166 country code format. This is to be used for monitoring.
* `prometheus-port` The port number for the Prometheus metrics server. Defaults to `2113`.
* `health-port` The port number for the plaintext health check server, exposing a `/health` endpoint. Defaults to
  `8081`.
* `skip-revocation-check` Allow client certificates that do not have OCSP or CRL endpoints for revocation checking.
* `db` Path to the local SQLite persistence database. Defaults to `router.db`. Set to an empty string to disable
  persistence.

Each Router and Edge Router must use its own database file on local storage. When running in a container, mount the
database path on a persistent volume. SQLite database files must not be shared between multiple Router replicas.

#### Usage example

`./router -libp2p-port 27000 -privkey pk.key -cert-path tls.crt -cert-key-path tlspk.key -client-ca ca-chain.pem -l "SWE"`

<a id="agent"></a>

## Setting up an MMS Agent

An MMS agent is required for sending and receiving messages to/from the MMS network. An MMS agent interfaces with the
MMS network by establishing a connection with an edgerouter and sending
MMTP protocol messages.  
It is up to the user of the MMS to implement their own agent, but here we provide a few key points to keep in mind when
implementing an agent:

* An agent shall establish a [websockets](https://developer.mozilla.org/en-US/docs/Web/API/WebSockets_API) connection
  with an ederouter on its specified `-port` before sending any MMTP-messages
* An agent must be authenticated to send MMTP-messages and to receive MRN-adressed messages. To connect authenticated to
  the edgerouter, the agent must present a valid MCP-certificate when connecting over websockets.  
  In many websocket libraries, this can be done by creating an **ssl context**, where a CA-file, a certificate file and
  a private key file is provided.
* An agent can connect unauthenticated, but may in that case only receive subject-cast MMTP-messages, when subscribed to
  that particular subject.
