"""A small, default-deny OpenFlow 1.3 firewall.

The switch starts with only a table-miss entry, so the first packet of every
flow is sent to this application.  The application makes one of three
decisions:

* drop it and install a high-priority drop flow for the same traffic,
* allow it and install a lower-priority allow flow with an output action,
* flood it (ARP only, so ARP inspection still sees every request/reply).

Once a flow is installed the switch handles the remaining packets at line
rate; the controller is no longer in the data path for that flow.

Policy is intentionally plain Python so it can be unit-tested without Ryu or
Mininet.  See ``tests/test_firewall_logic.py``.
"""

import ipaddress
import logging
import time

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib.packet import arp, ethernet, icmp, ipv4, ipv6, packet, tcp, udp
from ryu.ofproto import ofproto_v1_3

ETH_TYPE_IPV4 = 0x0800
ETH_TYPE_ARP = 0x0806
ETH_TYPE_IPV6 = 0x86DD

IPPROTO_ICMP = 1
IPPROTO_TCP = 6
IPPROTO_UDP = 17

ICMP_ECHO_REQUEST = 8
# Destination unreachable, time exceeded, parameter problem.  These carry the
# information path-MTU discovery and traceroute depend on, so a policy that
# blocks echo requests should still let them through.
ICMP_ERROR_TYPES = frozenset((3, 11, 12))


class PolicyFirewall(app_manager.RyuApp):
    """Default-deny OpenFlow firewall with proactive drop/allow flows."""

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    # Flow priorities: explicit drops beat allows, allows beat the table-miss.
    PRIORITY_DROP = 100
    PRIORITY_ALLOW = 50
    PRIORITY_TABLE_MISS = 0

    DROP_IDLE_TIMEOUT = 30
    ALLOW_IDLE_TIMEOUT = 60
    ARP_TTL = 300

    def __init__(self, *args, **kwargs):
        super(PolicyFirewall, self).__init__(*args, **kwargs)

        # Policy.  Edit these lists to change the firewall.
        self.blocked_ips = []       # exact addresses, e.g. ['10.0.0.1']
        self.blocked_cidrs = []     # networks, e.g. ['10.0.0.0/24']
        self.blocked_ports = [22, 80]   # ints, ranges like (8000, 8100), or '80-90'
        self.allowed_ports = [8080]     # default-deny allowlist
        self.block_icmp_echo = True
        self.default_deny = True

        # Runtime state.
        self.mac_to_port = {}       # dpid -> {mac: port}
        self.arp_table = {}         # (dpid, ip) -> (mac, last_seen)
        self.dropped = 0
        self.errors = 0
        self._last_log = 0.0
        self._suppressed = 0
        self.logger.setLevel(logging.INFO)

    # ------------------------------------------------------------------
    # OpenFlow plumbing
    # ------------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        dpid = getattr(datapath, 'id', 0)
        self.mac_to_port[dpid] = {}

        # Unknown traffic goes to the controller, without buffering, so the
        # controller sees full packets and can make a policy decision.
        match = parser.OFPMatch()
        actions = [
            parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                   ofproto.OFPCML_NO_BUFFER)
        ]
        self.add_flow(datapath, self.PRIORITY_TABLE_MISS, match, actions)

        # IPv6 is not implemented.  Default-deny it at the switch instead of
        # pretending the IPv4 rules also cover it.  Remove this flow (and add
        # IPv6 policy) if you need IPv6.
        self.add_flow(datapath, self.PRIORITY_DROP,
                      parser.OFPMatch(eth_type=ETH_TYPE_IPV6), [],
                      idle_timeout=0)

    def add_flow(self, datapath, priority, match, actions,
                 idle_timeout=0, hard_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        # No actions means drop.  An empty apply-actions instruction is also a
        # no-op on most switches, but leaving instructions empty is the
        # unambiguous OpenFlow spelling of "drop".
        inst = []
        if actions:
            inst.append(
                parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                             actions))
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        )
        datapath.send_msg(mod)

    def _send_packet_out(self, datapath, in_port, msg, out_port):
        """Send one packet out of ``out_port``.

        OVS in this lab uses ``n_buffers=0``, so packet-ins arrive with
        ``OFP_NO_BUFFER`` and the switch has no copy of the packet.  Echoing
        ``msg.data`` is what makes forwarding work at all.
        """
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        actions = [parser.OFPActionOutput(out_port)]
        if msg.buffer_id != ofproto.OFP_NO_BUFFER:
            out = parser.OFPPacketOut(
                datapath=datapath, buffer_id=msg.buffer_id,
                in_port=in_port, actions=actions)
        else:
            out = parser.OFPPacketOut(
                datapath=datapath, buffer_id=msg.buffer_id,
                in_port=in_port, actions=actions, data=msg.data)
        datapath.send_msg(out)

    # ------------------------------------------------------------------
    # Logging / counters
    # ------------------------------------------------------------------

    def _log(self, level, message, *args):
        """Log at most once per second, with a count of suppressed messages.

        A blocked port under a scan can generate thousands of packet-ins per
        second.  Logging each one turns a data-plane problem into a disk/CPU
        problem.
        """
        now = time.monotonic()
        if now - self._last_log >= 1.0:
            if self._suppressed:
                self.logger.info("[DROP] %d similar messages suppressed",
                                 self._suppressed)
                self._suppressed = 0
            self.logger.log(level, message, *args)
            self._last_log = now
        else:
            self._suppressed += 1

    def drop(self, reason, datapath=None, match_fields=None):
        """Count, log and (when possible) enforce a drop at the switch."""
        self.dropped += 1
        self._log(logging.INFO, "[DROP #%d] %s", self.dropped, reason)

        if datapath is None or not match_fields:
            return
        parser = datapath.ofproto_parser
        try:
            match = parser.OFPMatch(**match_fields)
        except Exception as exc:  # pragma: no cover - Ryu rejects bad fields
            self._log(logging.WARNING, "Could not build drop flow %s: %s",
                      match_fields, exc)
            return
        self.add_flow(datapath, self.PRIORITY_DROP, match, [],
                      idle_timeout=self.DROP_IDLE_TIMEOUT)

    def _allow(self, datapath, msg, in_port, out_port, match_fields):
        parser = datapath.ofproto_parser
        actions = [parser.OFPActionOutput(out_port)]
        try:
            match = parser.OFPMatch(**match_fields)
        except Exception as exc:  # pragma: no cover - Ryu rejects bad fields
            self._log(logging.WARNING, "Could not build allow flow %s: %s",
                      match_fields, exc)
            self._send_packet_out(datapath, in_port, msg, out_port)
            return
        self.add_flow(datapath, self.PRIORITY_ALLOW, match, actions,
                      idle_timeout=self.ALLOW_IDLE_TIMEOUT)
        self._send_packet_out(datapath, in_port, msg, out_port)

    # ------------------------------------------------------------------
    # Policy helpers
    # ------------------------------------------------------------------

    def _is_blocked_ip(self, address):
        if not address:
            return False
        try:
            addr = ipaddress.ip_address(address)
        except ValueError:
            return False

        ip_specs = ([self.blocked_ips] if isinstance(self.blocked_ips, str)
                    else list(self.blocked_ips))
        cidr_specs = ([self.blocked_cidrs] if isinstance(self.blocked_cidrs, str)
                      else list(self.blocked_cidrs))
        for spec in ip_specs + cidr_specs:
            try:
                text = str(spec)
                if '/' in text:
                    if addr in ipaddress.ip_network(text, strict=False):
                        return True
                elif addr == ipaddress.ip_address(text):
                    return True
            except ValueError:
                continue
        return False

    @staticmethod
    def _port_ranges(spec):
        """Yield ``(low, high)`` pairs from an int, range, tuple or string."""
        if isinstance(spec, (int, str)):
            spec = [spec]
        elif isinstance(spec, tuple) and len(spec) == 2:
            # A bare (low, high) tuple is one range.  A list such as
            # [22, 80] remains two separate ports.
            spec = [spec]
        for item in spec:
            if isinstance(item, bool):
                continue
            if isinstance(item, int):
                if 0 <= item <= 65535:
                    yield item, item
                continue
            if isinstance(item, str):
                text = item.strip()
                if '-' in text:
                    low, _, high = text.partition('-')
                    try:
                        low, high = int(low), int(high)
                    except ValueError:
                        continue
                else:
                    try:
                        low = high = int(text)
                    except ValueError:
                        continue
            elif isinstance(item, (tuple, list)) and len(item) == 2:
                try:
                    low, high = int(item[0]), int(item[1])
                except (TypeError, ValueError):
                    continue
            else:
                continue

            low, high = min(low, high), max(low, high)
            if 0 <= low <= 65535 and 0 <= high <= 65535:
                yield low, high

    def _port_in(self, port, spec):
        if port is None or not spec:
            return False
        return any(low <= port <= high for low, high in self._port_ranges(spec))

    def _arp_allowed(self, dpid, arp_pkt):
        """Reject an ARP claim for an address that already has another MAC."""
        src_ip = getattr(arp_pkt, 'src_ip', None)
        src_mac = getattr(arp_pkt, 'src_mac', None)
        if not src_ip or not src_mac or src_ip == '0.0.0.0':
            return True
        try:
            ipaddress.ip_address(src_ip)
        except ValueError:
            return True

        key = (dpid, src_ip)
        now = time.monotonic()
        known = self.arp_table.get(key)
        if known:
            known_mac, seen = known
            if known_mac.lower() != src_mac.lower() and now - seen < self.ARP_TTL:
                return False
        self.arp_table[key] = (src_mac, now)
        return True

    # ------------------------------------------------------------------
    # Packet handling
    # ------------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        in_port = msg.match['in_port']

        try:
            pkt = packet.Packet(msg.data)
            eth = pkt.get_protocol(ethernet.ethernet)
        except Exception as exc:
            self.errors += 1
            self._log(logging.WARNING, "[ERROR] malformed packet from %s: %s",
                      getattr(datapath, 'id', '?'), exc)
            return

        if eth is None:
            self.errors += 1
            self._log(logging.WARNING, "[ERROR] packet without Ethernet header")
            return

        dpid = getattr(datapath, 'id', 0)
        port_map = self.mac_to_port.setdefault(dpid, {})
        if getattr(eth, 'src', None):
            port_map[eth.src] = in_port
        out_port = port_map.get(getattr(eth, 'dst', None), ofproto.OFPP_FLOOD)

        arp_pkt = pkt.get_protocol(arp.arp)
        if arp_pkt:
            if not self._arp_allowed(dpid, arp_pkt):
                self.drop(
                    "ARP claim for %s from %s conflicts with the learned MAC"
                    % (getattr(arp_pkt, 'src_ip', '?'),
                       getattr(arp_pkt, 'src_mac', '?')),
                    datapath,
                    {
                        'eth_type': ETH_TYPE_ARP,
                        'arp_spa': getattr(arp_pkt, 'src_ip', None),
                        'arp_sha': getattr(arp_pkt, 'src_mac', None),
                    },
                )
                return
            # Do not install an ARP flow: every request/reply must be seen by
            # the ARP guard, not just the first one.
            self._send_packet_out(datapath, in_port, msg, out_port)
            return

        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt:
            self._handle_ipv4(datapath, msg, in_port, out_port, pkt, ip_pkt)
            return

        if pkt.get_protocol(ipv6.ipv6):
            self.drop("IPv6 is default-denied", datapath,
                      {'eth_type': ETH_TYPE_IPV6})
            return

        ethertype = getattr(eth, 'ethertype', None)
        self.drop("unhandled EtherType %s" % ethertype, datapath,
                  {'eth_type': ethertype} if ethertype else None)

    def _handle_ipv4(self, datapath, msg, in_port, out_port, pkt, ip_pkt):
        src_ip = ip_pkt.src
        dst_ip = ip_pkt.dst
        proto = getattr(ip_pkt, 'proto', None)

        # 1. Explicit IP block.  Prefer a narrow match so the rest of the
        #    address's traffic is not affected.
        src_blocked = self._is_blocked_ip(src_ip)
        dst_blocked = self._is_blocked_ip(dst_ip)
        if src_blocked or dst_blocked:
            match = {'eth_type': ETH_TYPE_IPV4}
            if src_blocked:
                match['ipv4_src'] = src_ip
            if dst_blocked:
                match['ipv4_dst'] = dst_ip
            self.drop("blocked IP %s -> %s" % (src_ip, dst_ip),
                      datapath, match)
            return

        tcp_pkt = pkt.get_protocol(tcp.tcp)
        udp_pkt = pkt.get_protocol(udp.udp)
        icmp_pkt = pkt.get_protocol(icmp.icmp)

        if tcp_pkt or udp_pkt:
            transport = 'TCP' if tcp_pkt else 'UDP'
            sport = tcp_pkt.src_port if tcp_pkt else udp_pkt.src_port
            dport = tcp_pkt.dst_port if tcp_pkt else udp_pkt.dst_port
            ipproto = IPPROTO_TCP if tcp_pkt else IPPROTO_UDP
            prefix = 'tcp' if tcp_pkt else 'udp'

            if sport is None or dport is None:
                base = {'eth_type': ETH_TYPE_IPV4,
                        'ipv4_src': src_ip, 'ipv4_dst': dst_ip,
                        'ip_proto': ipproto}
                self.drop("malformed %s packet without ports (%s -> %s)"
                          % (transport, src_ip, dst_ip), datapath, base)
                return

            match = {'eth_type': ETH_TYPE_IPV4, 'ip_proto': ipproto}
            if tcp_pkt:
                match.update(tcp_src=sport, tcp_dst=dport)
            else:
                match.update(udp_src=sport, udp_dst=dport)

            if self._port_in(sport, self.blocked_ports):
                drop_match = {'eth_type': ETH_TYPE_IPV4, 'ip_proto': ipproto,
                              prefix + '_src': sport}
                self.drop("blocked %s source port %d (%s -> %s)"
                          % (transport, sport, src_ip, dst_ip),
                          datapath, drop_match)
                return
            if self._port_in(dport, self.blocked_ports):
                drop_match = {'eth_type': ETH_TYPE_IPV4, 'ip_proto': ipproto,
                              prefix + '_dst': dport}
                self.drop("blocked %s destination port %d (%s -> %s)"
                          % (transport, dport, src_ip, dst_ip),
                          datapath, drop_match)
                return

            if (self._port_in(sport, self.allowed_ports) or
                    self._port_in(dport, self.allowed_ports)):
                allow_match = dict(match)
                allow_match['ipv4_src'] = src_ip
                allow_match['ipv4_dst'] = dst_ip
                self._allow(datapath, msg, in_port, out_port, allow_match)
                return

            if self.default_deny:
                deny_match = dict(match)
                deny_match['ipv4_src'] = src_ip
                deny_match['ipv4_dst'] = dst_ip
                self.drop("no allow rule for %s %s:%d -> %s:%d"
                          % (transport, src_ip, sport, dst_ip, dport),
                          datapath, deny_match)
            else:
                self._send_packet_out(datapath, in_port, msg, out_port)
            return

        if icmp_pkt or proto == IPPROTO_ICMP:
            icmp_type = getattr(icmp_pkt, 'type', None)
            base = {'eth_type': ETH_TYPE_IPV4, 'ip_proto': IPPROTO_ICMP,
                    'ipv4_src': src_ip, 'ipv4_dst': dst_ip}
            if icmp_type is not None:
                base['icmpv4_type'] = icmp_type

            if self.block_icmp_echo and icmp_type == ICMP_ECHO_REQUEST:
                self.drop("ICMP echo request %s -> %s" % (src_ip, dst_ip),
                          datapath, base)
                return
            if icmp_type in ICMP_ERROR_TYPES:
                # Let PMTU/traceroute errors through even under default-deny.
                self._allow(datapath, msg, in_port, out_port, base)
                return
            if self.default_deny:
                self.drop("ICMP type %s not allowed (%s -> %s)"
                          % (icmp_type, src_ip, dst_ip), datapath, base)
            else:
                self._send_packet_out(datapath, in_port, msg, out_port)
            return

        # Any other IP protocol (GRE, ESP, ...).
        base = {'eth_type': ETH_TYPE_IPV4, 'ipv4_src': src_ip,
                'ipv4_dst': dst_ip}
        if proto is not None:
            base['ip_proto'] = proto
        if self.default_deny:
            self.drop("IP protocol %s not allowed (%s -> %s)"
                      % (proto, src_ip, dst_ip), datapath, base)
        else:
            self._send_packet_out(datapath, in_port, msg, out_port)


# Backwards-compatible name for anyone importing the old class.
AdvancedFirewall = PolicyFirewall
