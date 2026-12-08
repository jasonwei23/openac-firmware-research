"""Message element types and their observed length bounds.

The numbers, names and bounds here are not inferred from RFC 5415. They were
read out of the vendor AC firmware TL-AC300 V5.0 1.0.3 (SHA-256 3c8ab146...
94ae1; raw table in ac300-analysis/element_map.json): `uac` keeps a dispatch
table of 0x30-byte records holding the type, a name string, the accepted
payload length range and the create/assemble/parse handlers. Entries were
kept only when all three handlers resolved to a `cw_*` symbol, which is what
separates the table from the unrelated 0x30-byte data that follows it.

Two namespaces exist and they share numbers:

  * ``STANDARD`` is what appears directly in a CAPWAP message element list.
  * ``PRIVATE`` is what appears inside message element 37, after the
    0x12345678 vendor field and the vendor type (see vendor_codec.py).

The private numbers 8, 9, 30, 99 and 192 match the types previously derived
from the AP side in ap5100-analysis/deep/, so the two sources corroborate
each other. A bounds check is worth having because a vendor parser silently
drops an element whose declared length falls outside these ranges, which
otherwise looks like "the AP ignored my configuration".
"""

from collections import namedtuple

ElementSpec = namedtuple('ElementSpec', 'element_type name minimum maximum')


def _specs(rows):
    return {number: ElementSpec(number, name, minimum, maximum)
            for number, (name, minimum, maximum) in rows.items()}


#: Element types in a CAPWAP element list. 1024..2047 are the IEEE 802.11
#: binding range; the rest is TP-Link's own numbering, which differs from
#: RFC 5415: Control IPv4/IPv6 are 10/11, Local IPv4/IPv6 are 30/54 and ECN
#: is 53. Types 9, 19, 42, 43 and 46 are not used here at all.
STANDARD = _specs({
        1: ('ac descriptor',                          12,   2076),
        2: ('ac ipv4 list',                            4,   4096),
        3: ('ac ipv6 list',                           16,   4096),
        4: ('ac name',                                 1,    512),
        5: ('ac name with priority',                   2,    513),
        6: ('ac timestamp',                            4,      4),
        7: ('add mac acl entry',                       8,   2042),
        8: ('add station',                             8,    522),
       10: ('capwap control ipv4 address',             6,      6),
       11: ('capwap control ipv6 address',            18,     18),
       12: ('capwap timers',                           2,      2),
       13: ('data transfer data',                      5,   4096),
       14: ('data transfer mode',                      1,      1),
       15: ('decryption error report',                 9,   2043),
       16: ('decryption error report period',          3,      3),
       17: ('delete mac acl entry',                    8,   2042),
       18: ('delete station',                          8,     10),
       20: ('discovery type',                          1,      1),
       21: ('duplicate ipv4 address',                 12,     14),
       22: ('duplicate ipv6 address',                 24,     26),
       23: ('idle timeout',                            4,      4),
       24: ('image data',                              1,   1025),
       25: ('image identifier',                        5,   1028),
       26: ('image information',                      20,     20),
       27: ('initiate download',                       0,      0),
       28: ('location data',                           1,   1024),
       29: ('maximum message length',                  2,      2),
       30: ('capwap local ipv4 address',               4,      4),
       31: ('radio administrative state',              2,      2),
       32: ('radio operational state',                 3,      3),
       33: ('result code',                             4,      4),
       34: ('returned message element',                3,    257),
       35: ('session id',                             16,     16),
       36: ('statistics timer',                        2,      2),
       37: ('vendor specific payload',                 7,  65535),
       38: ('wtp board data',                         14,   6172),
       39: ('wtp descriptor',                         33,   4096),
       40: ('wtp fallback',                            1,      1),
       41: ('frame tunnel mode',                       1,      1),
       44: ('wtp mac type',                            1,      1),
       45: ('wtp name',                                1,    512),
       47: ('wtp radio statistics',                   20,     20),
       48: ('wtp reboot statistics',                  15,     15),
       49: ('wtp static ip address information',      13,     13),
       50: ('wtp capability flag',                    16,     16),
       51: ('station rssi',                            5,   1024),
       52: ('station information list',                9,   1409),
       53: ('ecn support',                             1,      1),
       54: ('capwap local ipv6 address',              16,     16),
     1024: ('ieee 802.11 add wlan',                   20,   2048),
     1025: ('ieee 802.11 antenna',                     5,    259),
     1026: ('ieee 802.11 assigned wtp bssid',          8,      8),
     1027: ('ieee 802.11 delete wlan',                 2,      2),
     1028: ('ieee 802.11 direct sequence control',     8,     19),
     1029: ('ieee 802.11 information element',         4,   2048),
     1030: ('ieee 802.11 mac operation',              16,     16),
     1031: ('ieee 802.11 mic countermeasures',         8,      8),
     1032: ('ieee 802.11 multidomain capability',      8,      8),
     1033: ('ieee 802.11 ofdm control',                8,      8),
     1034: ('ieee 802.11 rate set',                    3,      9),
     1035: ('ieee 802.11 rsna error report',          40,     40),
     1036: ('ieee 802.11 station',                    14,    139),
     1037: ('ieee 802.11 station qos',                 8,      8),
     1038: ('ieee 802.11 station session key',        25,   1024),
     1040: ('ieee 802.11 supported rates',             3,      9),
     1041: ('ieee 802.11 tx power',                    4,      4),
     1042: ('ieee 802.11 tx power level',              4,     18),
     1043: ('ieee 802.11 update station qos',         15,     15),
     1044: ('ieee 802.11 update wlan',                 8,   2048),
     1045: ('ieee 802.11 wtp qos',                    34,     34),
     1046: ('ieee 802.11 wtp radio configuration',    16,     16),
     1047: ('ieee 802.11 delete wlan',                 4,      4),
     1048: ('ieee 802.11 wtp radio information',       5,      5),
})

#: Private type numbers carried inside message element 37.
PRIVATE = _specs({
        1: ('private station authentication request',           12,   1024),
        2: ('private station association request',              12,   1024),
        3: ('private station disauthentication',                 8,      8),
        4: ('private station authentication result',            16,   1024),
        5: ('private ap base parameter',                         8,      8),
        6: ('private channel state',                             2,      2),
        7: ('private power state',                               2,      2),
        8: ('private advanced radio parameter',                 16,     27),
        9: ('private wireless service parameter',                9,   1024),
       10: ('private rate',                                     55,     55),
       11: ('private station discovery',                         8,      8),
       12: ('private state report period',                       8,      8),
       13: ('private clear state',                               4,      4),
       14: ('private frame state',                             124,    124),
       18: ('private sn md5',                                   32,     32),
       19: ('private station authentication result',            16,   1024),
       20: ('private trans data request',                        4,  10240),
       26: ('private except',                                   24,     24),
       27: ('private ac info',                                   6,      6),
       28: ('private image update result',                       4,      4),
       29: ('private data tunnel mode',                          4,      4),
       30: ('private wlan list',                                 8,   1592),
       31: ('private sta list',                                  6,   1024),
       35: ('private reset mask',                                4,      4),
       37: ('private ap res info',                               5,      5),
       38: ('private spec msg sw',                               8,      8),
       39: ('private config type',                               4,      4),
       40: ('private portal data',                               2,  51200),
       42: ('private portal syn',                                2,  51200),
       43: ('private ap 11ac rate',                              4,      4),
       44: ('private ap capacity',                               4,      4),
       46: ('private ap tx stat',                              520,    520),
       47: ('private rpt para',                                 13,     13),
       48: ('private ap wire vlan',                              4,      4),
       56: ('private ap led status',                             4,      4),
       57: ('private ap led op',                                 4,      4),
       58: ('private ap spectral',                               4,      4),
       60: ('private ap offline mngr',                          24,     24),
       61: ('private ap user',                                 128,    128),
       62: ('private spec rssi',                                 4,      4),
       63: ('private mac filter',                                8,  10240),
       64: ('private ap switch link',                            4,      4),
       65: ('private ap config checksum',                       16,     16),
       66: ('private wechat white iplist',                       4,  51204),
       67: ('private ap wire vlan(type 2)',                      8,      8),
       68: ('private AP Trunk',                                  4,      4),
       69: ('private bandwidth control',                        11,    781),
       70: ('private broadcast storm control',                   5,      5),
       71: ('private dhcp defend',                               6,    174),
       72: ('private arp_defend',                                6,  50006),
       73: ('private station pmk request',                     101,    101),
       76: ('private wlan_rssi_orient',                          8,      8),
       77: ('private sta ip list',                               4,  27604),
       81: ('private apdb info',                                 1,  10240),
       82: ('private station statistics request',                4,   7604),
       83: ('private rssi statistics request',                  20,   5620),
       84: ('private ap statistics request',                    42,   2090),
       85: ('private statistics control request',                9,      9),
       86: ('private fail station request',                      4,   3404),
       87: ('private roaming control request',                  36,     36),
       88: ('private roaming trigger request',                   7,  23607),
       89: ('private roaming calculate result request',         10,  11402),
       90: ('delete implicitly leave station',                   8,     10),
       91: ('private AP Firmware Id',                           17,    145),
       92: ('private ndp para',                                 20,     52),
       93: ('private rrm neighs list',                           4,   1024),
       95: ('private ap log',                                    2,  32898),
       96: ('private ap log report para',                       13,     25),
       97: ('private dhcpv6 defend',                             6,    414),
       98: ('private nd_defend',                                 6,  11006),
       99: ('private wireless service parameter(new)',           9,   1024),
      102: ('ap working channel list',                          24,     24),
      103: ('private lldp',                                      4,      4),
      104: ('private lldp_report',                               4,   4804),
      109: ('private sniffing control request',                  5,      5),
      110: ('private sniffing statistics request',               4,   7004),
      111: ('private ap led mode control',                       4,      4),
      112: ('private igmp snooping config',                      3,   1024),
      113: ('private igmp snooping config by ssid',              4,   1024),
      114: ('private igmp query config',                         3,      3),
      115: ('private igmp query config by ssid',                 4,   1024),
      116: ('private igmp snooping group policy',                4,   1024),
      117: ('private mesh public control',                      10,  65535),
      118: ('private mesh private control',                      6,  65535),
      127: ('private radio role table',                          1,  10240),
      128: ('private sub_device_report',                         8,  65416),
      131: ('private nms_report_set_ap',                         9,  65417),
      133: ('private ap checksum result',                        1,      1),
      134: ('private capwap retransmit parameter',               4,      4),
      138: ('private station association request(new)',         17,   1024),
      139: ('private station association result(new)',          17,   1024),
      140: ('private vap info list',                             1,   1024),
      141: ('private time sync',                                 8,      8),
      142: ('private special frame rate ctrl',                   4,   1024),
      143: ('private wtp sub capability',                        2,   1024),
      144: ('private radio role table control',                  1,  10240),
      146: ('private edca set',                                 42,     42),
      147: ('private station vlan control',                      2,   2002),
      148: ('private wsrv enable para support(new)',            12,   1024),
      150: ('MESH2.0 Router join request transmit',              4,      4),
      151: ('private region table',                              4,  10240),
      152: ('private region config',                             1,      1),
      154: ('private mesh2 join type',                           4,      4),
      155: ('private chnl_scan',                                 2,    514),
      156: ('private chnl_scan_report',                        512,    512),
      157: ('private set_silence_params',                        3,      3),
      159: ('private telnet_config',                             3,      3),
      160: ('private rate',                                      4,      4),
      162: ('private port info',                                 1,    513),
      163: ('private lag config',                                3,     23),
      164: ('private fit_fat_button_status',                     4,      4),
      165: ('private trans tdcp or other data',                 12,  10240),
      167: ('private bluetooth config',                          9,      9),
      169: ('private ap web account',                            4,    132),
      175: ('private large fireware info',                      29,     29),
      176: ('private sub fireware info',                        26,     26),
      177: ('private sub fireware action',                       6,      6),
      180: ('AP crashdump',                                     12,     12),
      181: ('private ap_update_feature',                         8,      8),
      182: ('private ap_mlo_switch',                             1,      1),
      185: ('private localized_operation_switch',                5,      5),
      187: ('private model radio list',                          1,  65535),
      188: ('private radio mode config',                         3,      3),
      189: ('private ac pull msg',                               6,  65535),
      192: ('private config extension',                          5,  65255),
      198: ('private sta extra info',                            2,  65535),
      199: ('station bind info',                                 2,  65535),
      200: ('private ap extra info',                             2,  65535),
      201: ('private radio config extension',                    2,  65535),
      202: ('private arp_scan_information',                      3,  50003),
      203: ('arp nd proxy',                                      4,      4),
      204: ('broadcast and multicast rate limit',                4,  65535),
      205: ('radius authentication',                             8,   4118),
      206: ('private edca preset',                               4,  65535),
      207: ('private dynamic edca param',                        2,      2),
      210: ('private hardware info param',                      16,     16),
      211: ('private config info',                               0,  65535),
      212: ('private ap log mngt',                               4,  65535),
      213: ('private virtual vlan station information',          2,  65535),
      214: ('private virtual vlan white list information',       2,  65535),
      215: ('private usb mngt info',                             2,  65535),
      216: ('private ftp mngt info',                             2,  65535),
      217: ('private ap upgrade firmware path info',             4,   1028),
      219: ('private bluetooth gateway config',                  6,   2641),
      220: ('private third-party server config',                10,  65535),
      221: ('private third-party server connection control',     7,  65535),
      222: ('private small file transfer',                      35,  61730),
      223: ('private emergency mode discovery info',            76,    204),
})


def lookup(element_type, private=False):
    """Return the ElementSpec for a type, or None when the type is unregistered."""
    return (PRIVATE if private else STANDARD).get(element_type)


def check_length(element_type, length, private=False):
    """Validate a payload length against the recorded range.

    Returns the ElementSpec, or None for an unregistered type: an unknown
    type is not an error here, only an unknown one.
    """
    spec = lookup(element_type, private)
    if spec is None:
        return None
    if not spec.minimum <= length <= spec.maximum:
        raise ValueError(
            '%s length %d outside the observed %d..%d range'
            % (describe(element_type, private), length, spec.minimum, spec.maximum))
    return spec


def describe(element_type, private=False):
    """Human readable name for logs and error messages."""
    spec = lookup(element_type, private)
    if spec is None:
        return ('private' if private else 'element') + ' %d' % element_type
    return '%s (%s %d)' % (spec.name, 'private' if private else 'element', element_type)
