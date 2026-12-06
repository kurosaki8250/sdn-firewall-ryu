# Architecture and internals

This document explains how the firewall works, why it is built this way, and
the specific defects that made the original implementation non-functional.

---

## 1. What SDN changes

In a traditional network every switch forwards packets and a separate device
(or `iptables` on a host) inspects them. SDN splits the two:

| Plane | Component here | Job |
| --- | --- | --- |
| **Data plane** | Open vSwitch `s1` | Move packets, very fast, no opinions |
| **Control plane** | Ryu + `firewall.py` | Decide what is allowed, install flows |

The switch has a **flow table** and no forwarding policy of its own. When a
packet does not match a flow, the switch asks the controller. That question —
`OFPPacketIn` — is the hook this firewall uses.

The protocol between them is **OpenFlow 1.3**
(`OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]`, wire version `0x04`).

---

## 2. The topology

`sdn_topology.py` builds:

```text
h1 (10.0.0.1/24) ── s1 ── h2 (10.0.0.2/24)
                      │
                      └── c0: RemoteController 127.0.0.1:6633
```

```python
class MyTopo(Topo):
    def build(self):
        h1 = self.addHost('h1', ip='10.0.0.1/24')
        h2 = self.addHost('h2', ip='10.0.0.2/24')
        s1 = self.addSwitch('s1')
        self.addLink(h1, s1)
        self.addLink(h2, s1)
```

Three details matter:

```python
net = Mininet(topo=topo, controller=None, autoSetMacs=True)
net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6633)
net.start()
net.waitConnected()
```

- `controller=None` prevents Mininet from silently adding a *second* controller
  in addition to `c0`. The original code passed `RemoteController` **and**
  called `addController()`, producing two connections to the same Ryu instance.
- `waitConnected()` blocks until `s1` has actually attached, so tests never race
  the OpenFlow handshake.
- `autoSetMacs=True` gives deterministic MAC addresses, which makes captures and
  logs reproducible.

The controller is started with `--ofp-listen-host 127.0.0.1`. Ryu's default is
`0.0.0.0`, which would expose the unauthenticated OpenFlow control channel on
every interface.

---

## 3. The OpenFlow handshake

Ryu dispatches events in phases, and the decorator's second argument selects the
phase:

| Dispatcher | Phase | Used for |
| --- | --- | --- |
| `CONFIG_DISPATCHER` | Handshake complete, switch not yet forwarding | Installing the initial flow table |
| `MAIN_DISPATCHER` | Normal operation | Handling traffic |

When `s1` connects it sends `OFPSwitchFeatures`, handled at `CONFIG_DISPATCHER`:

```python
@set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
def switch_features_handler(self, ev):
    datapath = ev.msg.datapath
    ofproto  = datapath.ofproto
    parser   = datapath.ofproto_parser
    self.mac_to_port[datapath.id] = {}

    # Table-miss: send the whole packet to the controller.
    match   = parser.OFPMatch()
    actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                      ofproto.OFPCML_NO_BUFFER)]
    self.add_flow(datapath, 0, match, actions)

    # IPv6 is not implemented.  Deny it explicitly.
    self.add_flow(datapath, 100, parser.OFPMatch(eth_type=0x86dd), [])
```

### The table-miss rule

| Field | Value | Meaning |
| --- | --- | --- |
| `priority` | `0` | Lowest possible — anything specific wins |
| `match` | empty | Matches every packet |
| `actions` | `OFPP_CONTROLLER` | Send the packet to the controller |
| `max_len` | `OFPCML_NO_BUFFER` | Send the **whole** packet, keep no copy |

In OpenFlow 1.3 the table-miss is *defined* as the all-wildcard, priority-0
entry. The firewall relies on it to see the first packet of each flow, learn the
source MAC, and install a more specific flow.

`OFPCML_NO_BUFFER` is the detail that later explains both the drop mechanism and
the bug in section 7.

### Installing a flow

```python
def add_flow(self, datapath, priority, match, actions,
             idle_timeout=0, hard_timeout=0):
    ofproto = datapath.ofproto
    parser  = datapath.ofproto_parser

    inst = []
    if actions:
        inst.append(
            parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions))

    mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                            match=match, instructions=inst,
                            idle_timeout=idle_timeout,
                            hard_timeout=hard_timeout)
    datapath.send_msg(mod)
```

`OFPIT_APPLY_ACTIONS` means "execute these actions immediately" (as opposed to
`OFPIT_WRITE_ACTIONS`, which stages them for the action set). An empty
instruction list is the unambiguous OpenFlow spelling of **drop**.

### Flow priorities

| Priority | Purpose | Timeout |
| --- | --- | --- |
| `100` | Explicit drop (blocked IP/port/ICMP, IPv6, ARP spoof) | 30 s idle |
| `50` | Allow flow with an output action | 60 s idle |
| `0` | Table-miss to the controller | none |

Drops must outrank allows: if policy changes from allow to deny, the existing
priority-50 allow flow must not keep forwarding traffic. The idle timeout
guarantees a stale allow eventually disappears even if the policy changes while
the controller is running.

---

## 4. Handling a packet

```python
@set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
def packet_in_handler(self, ev):
    msg      = ev.msg
    datapath = msg.datapath
    in_port  = msg.match['in_port']

    try:
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
    except Exception as exc:
        self.errors += 1
        self._log(logging.WARNING, "[ERROR] malformed packet: %s", exc)
        return

    # Learn the source MAC so replies can be unicast.
    dpid = datapath.id
    self.mac_to_port.setdefault(dpid, {})[eth.src] = in_port
    out_port = self.mac_to_port[dpid].get(eth.dst, ofproto.OFPP_FLOOD)

    if pkt.get_protocol(arp.arp):
        ...                     # ARP guard, then forward
    elif pkt.get_protocol(ipv4.ipv4):
        ...                     # IPv4 policy
    elif pkt.get_protocol(ipv6.ipv6):
        self.drop("IPv6 is default-denied", ...)
    else:
        self.drop("unhandled EtherType ...", ...)
```

The parsing is wrapped in `try/except` because an exception in a Ryu event
handler propagates up and closes the switch connection. An attacker sending a
malformed frame could otherwise knock the switch off the controller repeatedly.

### The IPv4 policy, in evaluation order

| Order | Rule | Match/action |
| --- | --- | --- |
| 1 | Blocked IP or CIDR | `ipv4_src` / `ipv4_dst`, priority-100 drop |
| 2 | Blocked source port | `tcp_src` / `udp_src`, priority-100 drop |
| 3 | Blocked destination port | `tcp_dst` / `udp_dst`, priority-100 drop |
| 4 | Allowlisted source or destination port | full 5-tuple, priority-50 allow |
| 5 | ICMP echo request (`type 8`) | priority-100 drop |
| 6 | ICMP error (`type 3`, `11`, `12`) | priority-50 allow |
| 7 | Anything else | default-deny, priority-100 drop |

`blocked_ports` and `allowed_ports` accept integers, `(low, high)` tuples, and
strings such as `'80-90'`. `blocked_ips` takes exact addresses; `blocked_cidrs`
takes networks such as `10.0.0.0/24`.

Blocked **source** and destination ports are both checked. That makes the policy
bidirectional, but it also means a rule for port 22 blocks SSH replies as well
as requests. There is no connection tracking, so port matching is the only way
to express "allow the reply to an outbound flow."

### Why `return` is a drop

The switch was told `OFPCML_NO_BUFFER`, so it kept **no copy** of the packet —
the payload in `msg.data` is all that exists. If the controller does not send an
`OFPPacketOut`, the packet simply ceases to exist.

Silence *is* the drop. This is also why the sender sees a **timeout** rather
than a rejection: nothing replies, not even with an error. For a blocked flow,
the controller also installs a priority-100 drop flow, so the next packet is
discarded by the switch without another `PacketIn`.

---

## 5. ARP and the spoof guard

Before `h1` can send an IP packet to `10.0.0.2`, it must resolve that address to
a MAC address with **ARP**. ARP has no IPv4 header, so it is handled before the
IPv4 policy.

The firewall keeps `arp_table[(dpid, ip)] = (mac, last_seen)`. On every ARP
request or reply:

1. If the sender IP is `0.0.0.0` or invalid, forward it (DHCP probes, malformed
   claims are not trusted for learning).
2. If the IP is already known with a different MAC and the entry is younger
   than `ARP_TTL` (300 s), **drop** the packet and install a priority-100 drop
   flow matching `arp_spa` / `arp_sha`.
3. Otherwise learn/refresh the mapping and forward.

ARP is deliberately **not** cached as a flow. If it were, the switch would
forward later ARP without the controller seeing it, and the guard would only
inspect the first exchange.

This is first-come, first-served: an attacker who speaks first can claim an IP
until the entry expires or the controller restarts. It is not cryptographic ARP
security (802.1X, Dynamic ARP Inspection, or static bindings). It does stop the
trivial "second host claims the same IP" spoof that the original code forwarded
blindly.

---

## 6. MAC learning

The original code used `OFPP_FLOOD` for everything and never populated
`mac_to_port`. The rewrite learns `eth.src -> in_port` per datapath and uses the
learned port for unicast output:

```python
port_map[eth.src] = in_port
out_port = port_map.get(eth.dst, ofproto.OFPP_FLOOD)
```

The first packet to an unknown destination is flooded (which is also how ARP
works). Once both hosts have spoken, allow flows carry the learned output port,
as the demo's flow table shows:

```text
priority=50,tcp,...,tp_src=8080,tp_dst=52452 actions=output:1
priority=50,tcp,...,tp_src=52452,tp_dst=8080 actions=output:2
```

This is a single-switch learning bridge. It does not implement VLANs, port
security, or STP.

---

## 7. The bug that made the network dead

The original forwarding path was:

```python
actions = [parser.OFPActionOutput(ofproto.OFPP_FLOOD)]
out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                          in_port=in_port, actions=actions)   # ← no data
datapath.send_msg(out)
```

`OFPPacketOut` says *"forward the packet identified by `buffer_id`"*. Because the
table-miss rule used `OFPCML_NO_BUFFER`, Open vSwitch does not buffer, and
`msg.buffer_id` is `OFP_NO_BUFFER` (`0xffffffff`) — *"I kept no copy, here is the
whole packet."*

So the controller asked the switch to forward a buffer that **did not exist**,
and supplied **no payload**. The switch had nothing to send. Every allowed packet
evaporated.

The correct idiom:

```python
if msg.buffer_id != ofproto.OFP_NO_BUFFER:
    out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                              in_port=in_port, actions=actions)
else:
    out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                              in_port=in_port, actions=actions, data=msg.data)
```

### Why this was so hard to see

The failure mode masqueraded as success:

| Observation | Wrong conclusion | Reality |
| --- | --- | --- |
| `ping` fails | "ICMP blocking works" | ARP never resolved, no ICMP was ever sent |
| `pingall` 100% dropped | "Firewall works" | Nothing was ever forwarded |
| No `[DROP]` lines | "Logging is broken" | The handler never saw an IP packet |

The giveaway is the **absence** of drop logs. A working firewall that blocks
ICMP *must* log the ICMP it blocked. Silence meant the packets never got that far.

`tests/test_firewall_logic.py` asserts that the packet-out carries
`data=msg.data` when unbuffered, and omits it when a real buffer id is present.

---

## 8. Reading the demo results

```text
--- ICMP: h1 ping h2 (expect 100% packet loss) ---
2 packets transmitted, 0 received, 100% packet loss, time 1027ms

--- TCP/80: blocked port (expect http_code=000 exit=28) ---
http_code=000 exit=28

--- TCP/8080: allowed port (expect http_code=200 exit=0) ---
http_code=200 exit=0
```

| Result | Interpretation |
| --- | --- |
| `100% packet loss` | ICMP echo requests dropped; ICMP errors are still allowed |
| `exit=28` | curl timeout — the SYN was **silently dropped**, not rejected |
| `http_code=200` | HTTP works on an allowed port; the network is healthy |

A *closed* port returns `exit=7` (connection refused) because the kernel sends an
RST. A *filtered* port returns `exit=28` because nothing answers. The distinction
is what separates "firewall" from "broken service".

The flow table is the second half of the story:

```text
priority=100,icmp,nw_src=10.0.0.1,nw_dst=10.0.0.2,icmp_type=8 actions=drop
priority=100,tcp,tp_dst=80 actions=drop
priority=50,tcp,...,tp_dst=8080 actions=output:2
priority=0 actions=CONTROLLER:65535
```

The drop flows have `n_packets` counters that include the first packet (which
came to the controller) and the later packets (which the switch dropped
directly). That is the difference between this version and the original
reactive implementation.

---

## 9. Limitations and production gaps

1. **No connection tracking.** The policy cannot distinguish a solicited reply
   from an unsolicited connection. Port matching is bidirectional by design.
2. **Global port rules.** `blocked_ports` / `allowed_ports` are not scoped to a
   source/destination pair.
3. **Per-flow allow entries.** A port scan creates many short-lived flows.
   Idle timeouts bound the table, but a production design would use a
   default-drop flow in a separate table, or a stateful pipeline.
4. **ARP guard is not authentication.** First speaker wins until the TTL or a
   controller restart.
5. **IPv6 is denied, not filtered.** Adding IPv6 means adding IPv6 matches,
   neighbor discovery policy, and tests.
6. **Policy is in memory.** No persistence, no transactional policy reload.
7. **No TLS on the control channel.** It is loopback-only, but a remote
   controller needs OpenFlow TLS.
8. **Ryu 4.34 is old.** It is pinned in an isolated venv with a compatibility
   patch. A long-term project should evaluate `os-ken` or a maintained
   controller.
9. **No HA, no multi-switch topology.** One controller, one switch, no
   controller failover or distributed policy.

---

## 10. Quick reference

| Constant | Value | Used for |
| --- | --- | --- |
| `OFPP_CONTROLLER` | `0xfffffffd` | Send to controller |
| `OFPP_FLOOD` | `0xfffffffb` | Flood to all ports except ingress |
| `OFPCML_NO_BUFFER` | `0xffff` | Send whole packet, do not buffer |
| `OFP_NO_BUFFER` | `0xffffffff` | "No buffer id" sentinel |
| `OFPIT_APPLY_ACTIONS` | `4` | Execute actions immediately |

| Tool | Version |
| --- | --- |
| Ryu | 4.34 |
| Mininet | 2.3.0 |
| Open vSwitch | 2.17.12 |
| OpenFlow | 1.3 |
| Ubuntu | 22.04.5 LTS |
