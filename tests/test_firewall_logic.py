"""Offline verification of firewall.py's packet decisions.

Ryu and Mininet only run on Linux, but the firewall's policy is plain Python.
This test stubs the Ryu modules so the allow/drop logic and the flows it
installs can be checked on any OS:

    python tests/test_firewall_logic.py
"""

import logging
import os
import sys
import time
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


# --------------------------------------------------------------------------
# Minimal Ryu stubs
# --------------------------------------------------------------------------

class RyuApp:
    def __init__(self, *args, **kwargs):
        self.logger = logging.getLogger('firewall-test')


class Proto:
    """Stand-in for ryu.lib.packet protocol objects."""

    def __init__(self, **fields):
        self.__dict__.update(fields)


class Ethernet(Proto):
    pass


class IPv4(Proto):
    pass


class IPv6(Proto):
    pass


class ARP(Proto):
    pass


class TCP(Proto):
    pass


class UDP(Proto):
    pass


class ICMP(Proto):
    pass


class Packet:
    def __init__(self, data):
        # Real Ryu parses bytes.  Tests pass a small dict of protocol objects;
        # anything else stands in for a malformed frame.
        if not isinstance(data, dict):
            raise ValueError('malformed packet')
        self._protocols = data

    def get_protocol(self, cls):
        return self._protocols.get(cls.__name__)


def set_ev_cls(*args, **kwargs):
    def decorator(fn):
        return fn
    return decorator


class EventOFPSwitchFeatures:
    pass


class EventOFPPacketIn:
    pass


class FakeOfproto:
    OFPP_FLOOD = 0xFFFFFFFB
    OFPP_CONTROLLER = 0xFFFFFFFD
    OFPCML_NO_BUFFER = 0xFFFF
    OFPIT_APPLY_ACTIONS = 4
    OFP_NO_BUFFER = 0xFFFFFFFF


class FakeParser:
    def OFPActionOutput(self, port, max_len=None):
        return ('output', port)

    def OFPPacketOut(self, **kwargs):
        return ('packetout', kwargs)

    def OFPFlowMod(self, **kwargs):
        return ('flowmod', kwargs)

    def OFPMatch(self, **kwargs):
        return ('match', kwargs)

    def OFPInstructionActions(self, itype, actions):
        return ('instructions', itype, actions)


class FakeDatapath:
    ofproto = FakeOfproto()
    ofproto_parser = FakeParser()

    def __init__(self, dpid=1):
        self.id = dpid
        self.sent = []

    def send_msg(self, msg):
        self.sent.append(msg)


class FakeMsg:
    def __init__(self, data, in_port=1, buffer_id=0xFFFFFFFF):
        self.data = data
        self.match = {'in_port': in_port}
        self.buffer_id = buffer_id
        self.datapath = FakeDatapath()


class FakeEvent:
    def __init__(self, msg):
        self.msg = msg


def _install_stubs():
    def module(name, **attrs):
        mod = types.ModuleType(name)
        for key, value in attrs.items():
            setattr(mod, key, value)
        sys.modules[name] = mod
        return mod

    module('ryu')
    module('ryu.base')
    module('ryu.base.app_manager', RyuApp=RyuApp)
    module('ryu.controller')
    module('ryu.controller.ofp_event',
           EventOFPSwitchFeatures=EventOFPSwitchFeatures,
           EventOFPPacketIn=EventOFPPacketIn)
    module('ryu.controller.handler',
           MAIN_DISPATCHER=1,
           CONFIG_DISPATCHER=2,
           set_ev_cls=set_ev_cls)
    module('ryu.ofproto')
    module('ryu.ofproto.ofproto_v1_3', OFP_VERSION=0x04)
    module('ryu.lib')
    # In real Ryu these are submodules, e.g. ryu.lib.packet.ethernet.ethernet
    module('ryu.lib.packet',
           packet=types.SimpleNamespace(Packet=Packet),
           ethernet=types.SimpleNamespace(ethernet=Ethernet),
           ipv4=types.SimpleNamespace(ipv4=IPv4),
           ipv6=types.SimpleNamespace(ipv6=IPv6),
           arp=types.SimpleNamespace(arp=ARP),
           tcp=types.SimpleNamespace(tcp=TCP),
           udp=types.SimpleNamespace(udp=UDP),
           icmp=types.SimpleNamespace(icmp=ICMP))


_install_stubs()

import firewall  # noqa: E402  (import after stubs are installed)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

MAC_H1 = '00:00:00:00:00:01'
MAC_H2 = '00:00:00:00:00:02'


def eth(src=MAC_H1, dst=MAC_H2, ethertype=0x0800):
    return Ethernet(src=src, dst=dst, ethertype=ethertype)


def ip_packet(src='10.0.0.1', dst='10.0.0.2', proto=6, eth_pkt=None, **extra):
    protocols = {
        'Ethernet': eth_pkt or eth(),
        'IPv4': IPv4(src=src, dst=dst, proto=proto),
    }
    protocols.update(extra)
    return protocols


def arp_packet(src_ip='10.0.0.1', src_mac=MAC_H1, opcode=1):
    return {
        'Ethernet': eth(src=src_mac, dst='ff:ff:ff:ff:ff:ff',
                        ethertype=0x0806),
        'ARP': ARP(opcode=opcode, src_ip=src_ip, src_mac=src_mac,
                   dst_ip='10.0.0.2', dst_mac='00:00:00:00:00:00'),
    }


class FirewallTestCase(unittest.TestCase):
    def setUp(self):
        self.app = firewall.PolicyFirewall()
        self.app.logger.setLevel(logging.CRITICAL)

    def run_packet(self, protocols, in_port=1, buffer_id=0xFFFFFFFF):
        msg = FakeMsg(protocols, in_port=in_port, buffer_id=buffer_id)
        self.app.packet_in_handler(FakeEvent(msg))
        return msg.datapath.sent

    @staticmethod
    def packetouts(sent):
        return [m for m in sent if m[0] == 'packetout']

    @staticmethod
    def flowmods(sent):
        return [m for m in sent if m[0] == 'flowmod']

    @staticmethod
    def match_of(flow):
        return flow[1]['match'][1]

    # -- switch setup -------------------------------------------------

    def test_table_miss_and_ipv6_drop_are_installed(self):
        dp = FakeDatapath()
        msg = types.SimpleNamespace(datapath=dp)
        self.app.switch_features_handler(FakeEvent(msg))
        flows = self.flowmods(dp.sent)
        by_priority = {f[1]['priority']: f for f in flows}
        self.assertIn(0, by_priority)
        self.assertIn(firewall.PolicyFirewall.PRIORITY_DROP, by_priority)
        self.assertEqual(
            self.match_of(by_priority[firewall.PolicyFirewall.PRIORITY_DROP]),
            {'eth_type': 0x86dd})

    # -- ICMP ---------------------------------------------------------

    def test_icmp_echo_is_dropped_and_flow_installed(self):
        sent = self.run_packet(ip_packet(proto=1, ICMP=ICMP(type=8)))
        self.assertEqual(self.packetouts(sent), [])
        flows = self.flowmods(sent)
        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0][1]['priority'], 100)
        self.assertEqual(self.match_of(flows[0])['icmpv4_type'], 8)
        self.assertEqual(self.app.dropped, 1)

    def test_icmp_error_is_allowed_for_pmtu(self):
        sent = self.run_packet(ip_packet(proto=1, ICMP=ICMP(type=3)))
        self.assertEqual(len(self.packetouts(sent)), 1)
        flows = self.flowmods(sent)
        self.assertEqual(flows[0][1]['priority'], 50)
        self.assertEqual(self.match_of(flows[0])['icmpv4_type'], 3)

    # -- ports --------------------------------------------------------

    def test_blocked_tcp_port_is_dropped(self):
        sent = self.run_packet(
            ip_packet(TCP=TCP(src_port=50000, dst_port=80)))
        self.assertEqual(self.packetouts(sent), [])
        flows = self.flowmods(sent)
        self.assertEqual(self.match_of(flows[0])['tcp_dst'], 80)

    def test_blocked_udp_port_is_dropped(self):
        sent = self.run_packet(
            ip_packet(proto=17, UDP=UDP(src_port=50000, dst_port=22)))
        self.assertEqual(self.packetouts(sent), [])
        flows = self.flowmods(sent)
        self.assertEqual(self.match_of(flows[0])['udp_dst'], 22)

    def test_blocked_port_range_is_supported(self):
        self.app.blocked_ports = [(8000, 8100)]
        sent = self.run_packet(
            ip_packet(TCP=TCP(src_port=50000, dst_port=8050)))
        self.assertEqual(self.packetouts(sent), [])

    def test_bare_tuple_is_treated_as_one_range(self):
        self.app.blocked_ports = (8000, 8100)
        sent = self.run_packet(
            ip_packet(TCP=TCP(src_port=50000, dst_port=8050)))
        self.assertEqual(self.packetouts(sent), [])

    def test_string_port_range_is_supported(self):
        self.app.blocked_ports = ['80-90']
        sent = self.run_packet(
            ip_packet(TCP=TCP(src_port=50000, dst_port=85)))
        self.assertEqual(self.packetouts(sent), [])

    def test_allowed_port_range_is_supported(self):
        self.app.allowed_ports = ['8080-8090']
        sent = self.run_packet(
            ip_packet(TCP=TCP(src_port=50000, dst_port=8085)))
        self.assertEqual(len(self.packetouts(sent)), 1)

    def test_malformed_tcp_without_ports_is_dropped(self):
        sent = self.run_packet(
            ip_packet(TCP=TCP(src_port=None, dst_port=None)))
        self.assertEqual(self.packetouts(sent), [])
        self.assertEqual(self.app.dropped, 1)

    def test_allowed_tcp_port_is_forwarded(self):
        sent = self.run_packet(
            ip_packet(TCP=TCP(src_port=50000, dst_port=8080)))
        packetouts = self.packetouts(sent)
        self.assertEqual(len(packetouts), 1)
        self.assertEqual(packetouts[0][1]['actions'][0][1],
                         FakeOfproto.OFPP_FLOOD)
        flows = self.flowmods(sent)
        self.assertEqual(flows[0][1]['priority'], 50)

    def test_default_deny_drops_unlisted_port(self):
        sent = self.run_packet(
            ip_packet(TCP=TCP(src_port=50000, dst_port=9999)))
        self.assertEqual(self.packetouts(sent), [])
        self.assertEqual(self.app.dropped, 1)

    def test_default_deny_can_be_disabled(self):
        self.app.default_deny = False
        sent = self.run_packet(
            ip_packet(TCP=TCP(src_port=50000, dst_port=9999)))
        self.assertEqual(len(self.packetouts(sent)), 1)

    # -- forwarding ---------------------------------------------------

    def test_forwarded_packet_carries_payload_when_unbuffered(self):
        # OVS reports n_buffers=0, so the packet-out must echo msg.data or the
        # switch has nothing to transmit (this was the upstream bug).
        protocols = ip_packet(TCP=TCP(src_port=50000, dst_port=8080))
        sent = self.run_packet(protocols)
        packetouts = self.packetouts(sent)
        self.assertEqual(len(packetouts), 1)
        self.assertEqual(packetouts[0][1]['data'], protocols)

    def test_forwarded_packet_uses_buffer_id_when_buffered(self):
        msg = FakeMsg(
            ip_packet(TCP=TCP(src_port=50000, dst_port=8080)), buffer_id=7)
        self.app.packet_in_handler(FakeEvent(msg))
        packetouts = self.packetouts(msg.datapath.sent)
        self.assertEqual(len(packetouts), 1)
        self.assertNotIn('data', packetouts[0][1])

    def test_mac_learning_uses_the_learned_port(self):
        # h1 -> h2: h1's MAC is learned on port 1, h2 is still unknown.
        first = self.run_packet(
            ip_packet(TCP=TCP(src_port=50000, dst_port=8080)), in_port=1)
        self.assertEqual(self.packetouts(first)[0][1]['actions'][0][1],
                         FakeOfproto.OFPP_FLOOD)

        # h2 replies from port 2.  h1's MAC is known now, so the reply goes
        # out of port 1, not to every port.
        reply_eth = eth(src=MAC_H2, dst=MAC_H1)
        second = self.run_packet(
            ip_packet(src='10.0.0.2', dst='10.0.0.1',
                      TCP=TCP(src_port=8080, dst_port=50000),
                      eth_pkt=reply_eth),
            in_port=2)
        self.assertEqual(self.packetouts(second)[0][1]['actions'][0][1], 1)

    # -- IP policy ----------------------------------------------------

    def test_blocked_source_ip_is_dropped(self):
        self.app.blocked_ips = ['10.0.0.1']
        sent = self.run_packet(
            ip_packet(TCP=TCP(src_port=50000, dst_port=8080)))
        self.assertEqual(self.packetouts(sent), [])
        self.assertEqual(self.match_of(self.flowmods(sent)[0])['ipv4_src'],
                         '10.0.0.1')

    def test_blocked_destination_ip_is_dropped(self):
        self.app.blocked_ips = ['10.0.0.2']
        sent = self.run_packet(
            ip_packet(TCP=TCP(src_port=50000, dst_port=8080)))
        self.assertEqual(self.packetouts(sent), [])
        self.assertEqual(self.match_of(self.flowmods(sent)[0])['ipv4_dst'],
                         '10.0.0.2')

    def test_blocked_cidr_is_supported(self):
        self.app.blocked_cidrs = ['10.0.0.0/24']
        sent = self.run_packet(
            ip_packet(src='10.0.0.55',
                      TCP=TCP(src_port=50000, dst_port=8080)))
        self.assertEqual(self.packetouts(sent), [])

    # -- ARP ----------------------------------------------------------

    def test_arp_is_forwarded_without_installing_a_flow(self):
        sent = self.run_packet(arp_packet())
        self.assertEqual(len(self.packetouts(sent)), 1)
        self.assertEqual(self.flowmods(sent), [])

    def test_arp_spoof_is_dropped(self):
        self.run_packet(arp_packet(src_mac=MAC_H1))
        sent = self.run_packet(
            arp_packet(src_mac='00:00:00:00:00:99'))
        self.assertEqual(self.packetouts(sent), [])
        self.assertEqual(self.app.dropped, 1)
        self.assertEqual(
            self.match_of(self.flowmods(sent)[0])['arp_sha'],
            '00:00:00:00:00:99')

    # -- malformed / other families ----------------------------------

    def test_malformed_packet_is_counted_not_raised(self):
        sent = self.run_packet(b'\x00\x01\x02')
        self.assertEqual(sent, [])
        self.assertEqual(self.app.errors, 1)

    def test_ipv6_is_dropped(self):
        protocols = {
            'Ethernet': eth(ethertype=0x86dd),
            'IPv6': IPv6(src='fe80::1', dst='fe80::2'),
        }
        sent = self.run_packet(protocols)
        self.assertEqual(self.packetouts(sent), [])
        self.assertEqual(self.match_of(self.flowmods(sent)[0])['eth_type'],
                         0x86dd)

    def test_unknown_ethertype_is_dropped(self):
        protocols = {'Ethernet': eth(ethertype=0x88cc)}
        sent = self.run_packet(protocols)
        self.assertEqual(self.packetouts(sent), [])
        self.assertEqual(self.match_of(self.flowmods(sent)[0])['eth_type'],
                         0x88cc)

    # -- counters / logging ------------------------------------------

    def test_drop_counter_accumulates(self):
        for _ in range(3):
            self.run_packet(ip_packet(proto=1, ICMP=ICMP(type=8)))
        self.assertEqual(self.app.dropped, 3)

    def test_drop_logging_is_rate_limited(self):
        with mock.patch('firewall.time.monotonic', return_value=100.0):
            self.app._last_log = 100.0
            for _ in range(3):
                self.app.drop('repeat')
        self.assertEqual(self.app.dropped, 3)
        self.assertEqual(self.app._suppressed, 3)


if __name__ == '__main__':
    unittest.main(verbosity=2)
