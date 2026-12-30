#!/usr/bin/env python3
"""
NE_Scan Toolkit — Offline MIB Database (20 Modules / 318 OIDs)
================================================================
ฐานข้อมูล MIB แบบออฟไลน์สำหรับแปลชื่อ OID <-> ชื่อวัตถุ ค้นหา Subtree และดูโครงสร้าง MIB
(หมายเหตุ: ระบบนี้ไม่ซ้ำซ้อนกับ OUI โดยใช้ `mac_ip_db.py` ของ NE_Scan เป็นแหล่ง OUI หลัก)
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Sequence

from ne_toolkit.snmp import SnmpCodecError, format_oid, is_oid_prefix, parse_oid

MIB_DB_UPDATED = "2026-12"

VALID_MIB_ACCESS: tuple[str, ...] = (
    "read-only",
    "read-write",
    "read-create",
    "not-accessible",
    "accessible-for-notify",
)

VALID_MIB_STATUS: tuple[str, ...] = (
    "current",
    "mandatory",
    "deprecated",
    "obsolete",
)


@dataclass(frozen=True)
class MibNode:
    """โหนดวัตถุ MIB หนึ่งรายการพร้อมข้อมูลเมตา"""

    oid: tuple[int, ...]
    oid_str: str
    name: str
    module: str
    syntax: str
    access: str
    status: str = "current"
    description: str = ""
    parent_oid: str = ""
    children_oids: tuple[str, ...] = ()
    is_scalar: bool = False
    is_table: bool = False
    is_row: bool = False

    def __post_init__(self) -> None:
        parsed = parse_oid(self.oid)
        object.__setattr__(self, "oid", parsed)
        object.__setattr__(self, "oid_str", format_oid(parsed))
        if self.access not in VALID_MIB_ACCESS:
            raise ValueError(f"Invalid MIB access '{self.access}' for {self.name}")
        if self.status not in VALID_MIB_STATUS:
            raise ValueError(f"Invalid MIB status '{self.status}' for {self.name}")

    @property
    def qualified_name(self) -> str:
        """ชื่อเต็มแบบ MODULE::objectName"""
        return f"{self.module}::{self.name}"

    def to_dict(self) -> dict[str, Any]:
        """แปลงโหนด MIB เป็น dict"""
        return {
            "oid": self.oid_str,
            "oid_tuple": list(self.oid),
            "name": self.name,
            "module": self.module,
            "qualified_name": self.qualified_name,
            "syntax": self.syntax,
            "access": self.access,
            "status": self.status,
            "description": self.description,
            "parent_oid": self.parent_oid,
            "children_oids": list(self.children_oids),
            "is_scalar": self.is_scalar,
            "is_table": self.is_table,
            "is_row": self.is_row,
        }


@dataclass(frozen=True)
class MibModule:
    """ข้อมูลโมดูล MIB หนึ่งชุด"""

    name: str
    enterprise: str
    root_oids: tuple[str, ...]
    description: str
    node_count: int = 0
    related_root_oids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """แปลงโมดูล MIB เป็น dict"""
        return {
            "name": self.name,
            "enterprise": self.enterprise,
            "root_oids": list(self.root_oids),
            "related_root_oids": list(self.related_root_oids),
            "description": self.description,
            "node_count": self.node_count,
        }


def _node(
    oid_str: str,
    name: str,
    module: str,
    syntax: str,
    access: str,
    description: str,
    *,
    status: str = "current",
    is_scalar: bool = False,
    is_table: bool = False,
    is_row: bool = False,
) -> MibNode:
    parsed = parse_oid(oid_str)
    return MibNode(
        oid=parsed,
        oid_str=format_oid(parsed),
        name=name,
        module=module,
        syntax=syntax,
        access=access,
        status=status,
        description=description,
        is_scalar=is_scalar,
        is_table=is_table,
        is_row=is_row,
    )


def _build_builtin_modules() -> tuple[MibModule, ...]:
    return (
        MibModule(
            name="SNMPv2-MIB",
            enterprise="IETF",
            root_oids=("1.3.6.1.2.1.1", "1.3.6.1.2.1.11", "1.3.6.1.6.3.1"),
            description="The MIB module for SNMP entities, system group, SNMP counters, and standard traps.",
        ),
        MibModule(
            name="RFC1213-MIB",
            enterprise="IETF",
            root_oids=(
                "1.3.6.1.2.1.3",
                "1.3.6.1.2.1.4.21",
                "1.3.6.1.2.1.5",
                "1.3.6.1.2.1.8",
                "1.3.6.1.2.1.10",
            ),
            related_root_oids=(
                "1.3.6.1.2.1.1",
                "1.3.6.1.2.1.2",
                "1.3.6.1.2.1.4",
                "1.3.6.1.2.1.6",
                "1.3.6.1.2.1.7",
                "1.3.6.1.2.1.11",
            ),
            description="Management Information Base for Network Management of TCP/IP-based internets: MIB-II.",
        ),
        MibModule(
            name="IF-MIB",
            enterprise="IETF",
            root_oids=("1.3.6.1.2.1.2", "1.3.6.1.2.1.31"),
            description="The MIB module to describe generic objects for network interface sub-layers.",
        ),
        MibModule(
            name="IP-MIB",
            enterprise="IETF",
            root_oids=("1.3.6.1.2.1.4",),
            description="The MIB module for managing IP and ICMP implementations, IP addresses, and ARP tables.",
        ),
        MibModule(
            name="IP-FORWARD-MIB",
            enterprise="IETF",
            root_oids=("1.3.6.1.2.1.4.24",),
            description="The MIB module for the management of CIDR multipath IP Routes.",
        ),
        MibModule(
            name="TCP-MIB",
            enterprise="IETF",
            root_oids=("1.3.6.1.2.1.6",),
            description="The MIB module for managing TCP implementations and active TCP connections.",
        ),
        MibModule(
            name="UDP-MIB",
            enterprise="IETF",
            root_oids=("1.3.6.1.2.1.7",),
            description="The MIB module for managing UDP implementations and UDP listener tables.",
        ),
        MibModule(
            name="HOST-RESOURCES-MIB",
            enterprise="IETF",
            root_oids=("1.3.6.1.2.1.25",),
            description="The MIB module for managing host systems including storage, processors, and software.",
        ),
        MibModule(
            name="BRIDGE-MIB",
            enterprise="IETF",
            root_oids=("1.3.6.1.2.1.17",),
            description="Definitions of Managed Objects for Bridges (spanning tree and forwarding database).",
        ),
        MibModule(
            name="Q-BRIDGE-MIB",
            enterprise="IETF",
            root_oids=("1.3.6.1.2.1.17.7",),
            description="The VLAN Bridge MIB module for managing Virtual Bridged Local Area Networks.",
        ),
        MibModule(
            name="CISCO-PROCESS-MIB",
            enterprise="Cisco",
            root_oids=("1.3.6.1.4.1.9.9.109",),
            description="The MIB module to describe active system processes and CPU utilization.",
        ),
        MibModule(
            name="CISCO-MEMORY-POOL-MIB",
            enterprise="Cisco",
            root_oids=("1.3.6.1.4.1.9.9.48",),
            description="MIB module for monitoring memory pools on Cisco IOS devices.",
        ),
        MibModule(
            name="CISCO-CONFIG-COPY-MIB",
            enterprise="Cisco",
            root_oids=("1.3.6.1.4.1.9.9.96",),
            description="MIB for copying configuration files on Cisco IOS devices via TFTP/SCP/SNMP.",
        ),
        MibModule(
            name="CISCO-PING-MIB",
            enterprise="Cisco",
            root_oids=("1.3.6.1.4.1.9.9.16",),
            description="MIB for initiating remote ICMP Echo (Proxy Ping) tests from Cisco routers.",
        ),
        MibModule(
            name="CISCO-NETFLOW-MIB",
            enterprise="Cisco",
            root_oids=("1.3.6.1.4.1.9.9.387",),
            description="MIB for configuring and monitoring NetFlow export collectors and timeouts.",
        ),
        MibModule(
            name="CISCO-CDP-MIB",
            enterprise="Cisco",
            root_oids=("1.3.6.1.4.1.9.9.23",),
            description="MIB for Cisco Discovery Protocol (CDP) interface settings and neighbor cache.",
        ),
        MibModule(
            name="CISCO-TCP-MIB",
            enterprise="Cisco",
            root_oids=("1.3.6.1.4.1.9.9.6",),
            description="Cisco extensions to TCP-MIB providing per-connection byte, packet, and SRTT counters.",
        ),
        MibModule(
            name="OLD-CISCO-CPU-MIB",
            enterprise="Cisco",
            root_oids=("1.3.6.1.4.1.9.2.1.56", "1.3.6.1.4.1.9.2.1.57", "1.3.6.1.4.1.9.2.1.58"),
            related_root_oids=("1.3.6.1.4.1.9.2.1",),
            description="Legacy Cisco lsystem CPU busy percentage objects (avgBusy1, avgBusy5, busyPer).",
        ),
        MibModule(
            name="OLD-CISCO-SYS-MIB",
            enterprise="Cisco",
            root_oids=("1.3.6.1.4.1.9.2.1",),
            description="Legacy Cisco lsystem device identity, memory, and config write objects.",
        ),
        MibModule(
            name="DHCP-MIB",
            enterprise="Microsoft",
            root_oids=("1.3.6.1.4.1.311.1.3",),
            description="Microsoft Windows DHCP Server MIB for packet counters and scope utilization.",
        ),
    )


def _build_builtin_nodes() -> tuple[MibNode, ...]:
    return (
        _node("1.3", "org", "RFC1213-MIB", "OBJECT-IDENTITY", "not-accessible", "ISO identified organization root."),
        _node("1.3.6", "dod", "RFC1213-MIB", "OBJECT-IDENTITY", "not-accessible", "US Department of Defense OID subtree."),
        _node("1.3.6.1", "internet", "RFC1213-MIB", "OBJECT-IDENTITY", "not-accessible", "Internet OID root."),
        _node("1.3.6.1.2", "mgmt", "RFC1213-MIB", "OBJECT-IDENTITY", "not-accessible", "IAB Management OID subtree."),
        _node("1.3.6.1.2.1", "mib-2", "RFC1213-MIB", "OBJECT-IDENTITY", "not-accessible", "MIB-II root subtree."),
        _node("1.3.6.1.4", "private", "RFC1213-MIB", "OBJECT-IDENTITY", "not-accessible", "Private enterprise OID subtree."),
        _node("1.3.6.1.4.1", "enterprises", "RFC1213-MIB", "OBJECT-IDENTITY", "not-accessible", "IANA enterprise numbers root."),
        _node("1.3.6.1.4.1.9", "cisco", "OLD-CISCO-SYS-MIB", "OBJECT-IDENTITY", "not-accessible", "Cisco Systems enterprise OID."),
        _node("1.3.6.1.4.1.9.1", "ciscoProducts", "OLD-CISCO-SYS-MIB", "OBJECT-IDENTITY", "not-accessible", "Cisco hardware product sysObjectIDs."),
        _node("1.3.6.1.4.1.9.2", "local", "OLD-CISCO-SYS-MIB", "OBJECT-IDENTITY", "not-accessible", "Cisco local enterprise MIBs."),
        _node("1.3.6.1.4.1.9.9", "ciscoMgmt", "CISCO-PROCESS-MIB", "OBJECT-IDENTITY", "not-accessible", "Cisco management MIBs root."),
        _node("1.3.6.1.4.1.311", "microsoft", "DHCP-MIB", "OBJECT-IDENTITY", "not-accessible", "Microsoft enterprise OID."),
        _node("1.3.6.1.4.1.311.1", "software", "DHCP-MIB", "OBJECT-IDENTITY", "not-accessible", "Microsoft Windows software MIBs."),
        _node("1.3.6.1.6", "snmpV2", "SNMPv2-MIB", "OBJECT-IDENTITY", "not-accessible", "SNMPv2 root."),
        _node("1.3.6.1.6.3", "snmpModules", "SNMPv2-MIB", "OBJECT-IDENTITY", "not-accessible", "SNMPv2 module definitions."),

        _node("1.3.6.1.2.1.1", "system", "SNMPv2-MIB", "OBJECT-IDENTITY", "not-accessible", "System group containing general device identity."),
        _node("1.3.6.1.2.1.1.1", "sysDescr", "SNMPv2-MIB", "DisplayString", "read-only", "Textual description of the entity hardware, OS, and networking software.", is_scalar=True),
        _node("1.3.6.1.2.1.1.2", "sysObjectID", "SNMPv2-MIB", "ObjectIdentifier", "read-only", "Vendor authoritative identification of the network management subsystem.", is_scalar=True),
        _node("1.3.6.1.2.1.1.3", "sysUpTime", "SNMPv2-MIB", "TimeTicks", "read-only", "Time in hundredths of a second since the network management portion was re-initialized.", is_scalar=True),
        _node("1.3.6.1.2.1.1.4", "sysContact", "SNMPv2-MIB", "DisplayString", "read-write", "Textual identification of the contact person for this managed node.", is_scalar=True),
        _node("1.3.6.1.2.1.1.5", "sysName", "SNMPv2-MIB", "DisplayString", "read-write", "Administratively-assigned name for this managed node (typically FQDN).", is_scalar=True),
        _node("1.3.6.1.2.1.1.6", "sysLocation", "SNMPv2-MIB", "DisplayString", "read-write", "Physical location of this node (e.g., rack, room, building).", is_scalar=True),
        _node("1.3.6.1.2.1.1.7", "sysServices", "SNMPv2-MIB", "Integer32", "read-only", "Value indicating the set of OSI layers that this entity primarily offers.", is_scalar=True),
        _node("1.3.6.1.2.1.1.8", "sysORLastChange", "SNMPv2-MIB", "TimeTicks", "read-only", "sysUpTime value at the time of the most recent change in sysORTable.", is_scalar=True),
        _node("1.3.6.1.2.1.1.9", "sysORTable", "SNMPv2-MIB", "SEQUENCE", "not-accessible", "Table listing capabilities supported by the SNMP entity.", is_table=True),
        _node("1.3.6.1.2.1.11", "snmp", "SNMPv2-MIB", "OBJECT-IDENTITY", "not-accessible", "SNMP protocol statistics group."),
        _node("1.3.6.1.2.1.11.1", "snmpInPkts", "SNMPv2-MIB", "Counter32", "read-only", "Total number of messages delivered to the SNMP entity.", is_scalar=True),
        _node("1.3.6.1.2.1.11.2", "snmpOutPkts", "SNMPv2-MIB", "Counter32", "read-only", "Total number of SNMP messages passed from the SNMP protocol entity.", is_scalar=True),
        _node("1.3.6.1.2.1.11.30", "snmpEnableAuthenTraps", "SNMPv2-MIB", "Integer32", "read-write", "Indicates whether the SNMP entity is permitted to generate authenticationFailure traps.", is_scalar=True),
        _node("1.3.6.1.6.3.1", "snmpMIB", "SNMPv2-MIB", "OBJECT-IDENTITY", "not-accessible", "The MIB module for SNMP entities."),
        _node("1.3.6.1.6.3.1.1.4", "snmpTrap", "SNMPv2-MIB", "OBJECT-IDENTITY", "not-accessible", "SNMP notification variables."),
        _node("1.3.6.1.6.3.1.1.4.1", "snmpTrapOID", "SNMPv2-MIB", "ObjectIdentifier", "accessible-for-notify", "Authoritative identification of the notification currently being sent."),
        _node("1.3.6.1.6.3.1.1.4.3", "snmpTrapEnterprise", "SNMPv2-MIB", "ObjectIdentifier", "accessible-for-notify", "Authoritative enterprise identification associated with a trap."),
        _node("1.3.6.1.6.3.1.1.5", "snmpTraps", "SNMPv2-MIB", "OBJECT-IDENTITY", "not-accessible", "Standard SNMPv2 well-known notification OIDs."),
        _node("1.3.6.1.6.3.1.1.5.1", "coldStart", "SNMPv2-MIB", "NOTIFICATION-TYPE", "accessible-for-notify", "Signifies that the SNMP entity is reinitializing with potential config changes."),
        _node("1.3.6.1.6.3.1.1.5.2", "warmStart", "SNMPv2-MIB", "NOTIFICATION-TYPE", "accessible-for-notify", "Signifies that the SNMP entity is reinitializing without config changes."),
        _node("1.3.6.1.6.3.1.1.5.5", "authenticationFailure", "SNMPv2-MIB", "NOTIFICATION-TYPE", "accessible-for-notify", "Signifies an SNMP protocol message failed authentication."),

        _node("1.3.6.1.2.1.3", "at", "RFC1213-MIB", "OBJECT-IDENTITY", "not-accessible", "Address Translation group (deprecated in favor of ipNetToMediaTable).", status="deprecated"),
        _node("1.3.6.1.2.1.3.1", "atTable", "RFC1213-MIB", "SEQUENCE", "not-accessible", "The Address Translation tables.", status="deprecated", is_table=True),
        _node("1.3.6.1.2.1.4.21", "ipRouteTable", "RFC1213-MIB", "SEQUENCE", "not-accessible", "This entity's IP Routing table.", status="deprecated", is_table=True),
        _node("1.3.6.1.2.1.4.21.1", "ipRouteEntry", "RFC1213-MIB", "SEQUENCE", "not-accessible", "A route to a particular destination.", status="deprecated", is_row=True),
        _node("1.3.6.1.2.1.4.21.1.1", "ipRouteDest", "RFC1213-MIB", "IpAddress", "read-write", "The destination IP address of this route.", status="deprecated"),
        _node("1.3.6.1.2.1.4.21.1.2", "ipRouteIfIndex", "RFC1213-MIB", "Integer32", "read-write", "Index of the local interface through which the next hop is reached.", status="deprecated"),
        _node("1.3.6.1.2.1.4.21.1.3", "ipRouteMetric1", "RFC1213-MIB", "Integer32", "read-write", "The primary routing metric for this route.", status="deprecated"),
        _node("1.3.6.1.2.1.4.21.1.7", "ipRouteNextHop", "RFC1213-MIB", "IpAddress", "read-write", "The IP address of the next hop of this route.", status="deprecated"),
        _node("1.3.6.1.2.1.4.21.1.8", "ipRouteType", "RFC1213-MIB", "Integer32", "read-write", "The type of route (other=1, invalid=2, direct=3, indirect=4).", status="deprecated"),
        _node("1.3.6.1.2.1.4.21.1.9", "ipRouteProto", "RFC1213-MIB", "Integer32", "read-only", "The routing mechanism via which this route was learned.", status="deprecated"),
        _node("1.3.6.1.2.1.4.21.1.11", "ipRouteMask", "RFC1213-MIB", "IpAddress", "read-write", "Mask logically ANDed with the destination address before comparison.", status="deprecated"),
        _node("1.3.6.1.2.1.5", "icmp", "RFC1213-MIB", "OBJECT-IDENTITY", "not-accessible", "ICMP statistics group."),
        _node("1.3.6.1.2.1.5.1", "icmpInMsgs", "RFC1213-MIB", "Counter32", "read-only", "Total number of ICMP messages which the entity received.", is_scalar=True),
        _node("1.3.6.1.2.1.5.14", "icmpOutMsgs", "RFC1213-MIB", "Counter32", "read-only", "Total number of ICMP messages which this entity attempted to send.", is_scalar=True),
        _node("1.3.6.1.2.1.8", "egp", "RFC1213-MIB", "OBJECT-IDENTITY", "not-accessible", "Exterior Gateway Protocol group."),
        _node("1.3.6.1.2.1.10", "transmission", "RFC1213-MIB", "OBJECT-IDENTITY", "not-accessible", "Media-specific transmission MIB subtree."),

        _node("1.3.6.1.2.1.2", "interfaces", "IF-MIB", "OBJECT-IDENTITY", "not-accessible", "Interfaces group."),
        _node("1.3.6.1.2.1.2.1", "ifNumber", "IF-MIB", "Integer32", "read-only", "Number of network interfaces present on this system.", is_scalar=True),
        _node("1.3.6.1.2.1.2.2", "ifTable", "IF-MIB", "SEQUENCE", "not-accessible", "A list of interface entries.", is_table=True),
        _node("1.3.6.1.2.1.2.2.1", "ifEntry", "IF-MIB", "SEQUENCE", "not-accessible", "An entry containing management information applicable to a particular interface.", is_row=True),
        _node("1.3.6.1.2.1.2.2.1.1", "ifIndex", "IF-MIB", "Integer32", "read-only", "A unique value, greater than zero, for each interface."),
        _node("1.3.6.1.2.1.2.2.1.2", "ifDescr", "IF-MIB", "DisplayString", "read-only", "Textual string containing information about the interface."),
        _node("1.3.6.1.2.1.2.2.1.3", "ifType", "IF-MIB", "Integer32", "read-only", "The type of interface (e.g., 6=ethernetCsmacd, 24=softwareLoopback)."),
        _node("1.3.6.1.2.1.2.2.1.4", "ifMtu", "IF-MIB", "Integer32", "read-only", "Size of the largest packet which can be sent/received on the interface."),
        _node("1.3.6.1.2.1.2.2.1.5", "ifSpeed", "IF-MIB", "Gauge32", "read-only", "Estimate of the interface's current bandwidth in bits per second."),
        _node("1.3.6.1.2.1.2.2.1.6", "ifPhysAddress", "IF-MIB", "PhysAddress", "read-only", "Interface's address at its protocol sub-layer (MAC address)."),
        _node("1.3.6.1.2.1.2.2.1.7", "ifAdminStatus", "IF-MIB", "Integer32", "read-write", "Desired state of the interface (up=1, down=2, testing=3)."),
        _node("1.3.6.1.2.1.2.2.1.8", "ifOperStatus", "IF-MIB", "Integer32", "read-only", "Current operational state of the interface (up=1, down=2)."),
        _node("1.3.6.1.2.1.2.2.1.9", "ifLastChange", "IF-MIB", "TimeTicks", "read-only", "Value of sysUpTime at the time the interface entered its current state."),
        _node("1.3.6.1.2.1.2.2.1.10", "ifInOctets", "IF-MIB", "Counter32", "read-only", "Total number of octets received on the interface, including framing characters."),
        _node("1.3.6.1.2.1.2.2.1.11", "ifInUcastPkts", "IF-MIB", "Counter32", "read-only", "Number of packets delivered by this sub-layer to a higher sub-layer."),
        _node("1.3.6.1.2.1.2.2.1.13", "ifInDiscards", "IF-MIB", "Counter32", "read-only", "Number of inbound packets chosen to be discarded."),
        _node("1.3.6.1.2.1.2.2.1.14", "ifInErrors", "IF-MIB", "Counter32", "read-only", "Number of inbound packets that contained errors preventing delivery."),
        _node("1.3.6.1.2.1.2.2.1.16", "ifOutOctets", "IF-MIB", "Counter32", "read-only", "Total number of octets transmitted out of the interface."),
        _node("1.3.6.1.2.1.2.2.1.17", "ifOutUcastPkts", "IF-MIB", "Counter32", "read-only", "Total number of packets that higher-level protocols requested be transmitted."),
        _node("1.3.6.1.2.1.2.2.1.19", "ifOutDiscards", "IF-MIB", "Counter32", "read-only", "Number of outbound packets chosen to be discarded."),
        _node("1.3.6.1.2.1.2.2.1.20", "ifOutErrors", "IF-MIB", "Counter32", "read-only", "Number of outbound packets that could not be transmitted because of errors."),
        _node("1.3.6.1.2.1.31", "ifMIB", "IF-MIB", "OBJECT-IDENTITY", "not-accessible", "The MIB module to describe generic objects for network interface sub-layers."),
        _node("1.3.6.1.2.1.31.1.1", "ifXTable", "IF-MIB", "SEQUENCE", "not-accessible", "A list of interface extension entries.", is_table=True),
        _node("1.3.6.1.2.1.31.1.1.1", "ifXEntry", "IF-MIB", "SEQUENCE", "not-accessible", "An entry containing 64-bit counters and naming extensions for an interface.", is_row=True),
        _node("1.3.6.1.2.1.31.1.1.1.1", "ifName", "IF-MIB", "DisplayString", "read-only", "Textual name of the interface assigned by the local device."),
        _node("1.3.6.1.2.1.31.1.1.1.6", "ifHCInOctets", "IF-MIB", "Counter64", "read-only", "Total number of octets received on the interface (64-bit counter)."),
        _node("1.3.6.1.2.1.31.1.1.1.10", "ifHCOutOctets", "IF-MIB", "Counter64", "read-only", "Total number of octets transmitted out of the interface (64-bit counter)."),
        _node("1.3.6.1.2.1.31.1.1.1.15", "ifHighSpeed", "IF-MIB", "Gauge32", "read-only", "Estimate of the interface's current bandwidth in units of 1,000,000 bps."),
        _node("1.3.6.1.2.1.31.1.1.1.18", "ifAlias", "IF-MIB", "DisplayString", "read-write", "Administratively-assigned alias name for an interface."),
        _node("1.3.6.1.6.3.1.1.5.3", "linkDown", "IF-MIB", "NOTIFICATION-TYPE", "accessible-for-notify", "Trap indicating an interface transitioned from up to down."),
        _node("1.3.6.1.6.3.1.1.5.4", "linkUp", "IF-MIB", "NOTIFICATION-TYPE", "accessible-for-notify", "Trap indicating an interface transitioned from down to up."),

        _node("1.3.6.1.2.1.4", "ip", "IP-MIB", "OBJECT-IDENTITY", "not-accessible", "IP group for IPv4 configuration, addressing, and ARP mappings."),
        _node("1.3.6.1.2.1.4.1", "ipForwarding", "IP-MIB", "Integer32", "read-write", "Indication of whether this entity is acting as an IP router (1=forwarding, 2=notForwarding).", is_scalar=True),
        _node("1.3.6.1.2.1.4.2", "ipDefaultTTL", "IP-MIB", "Integer32", "read-write", "Default value inserted into the Time-To-Live field of IP datagrams.", is_scalar=True),
        _node("1.3.6.1.2.1.4.20", "ipAddrTable", "IP-MIB", "SEQUENCE", "not-accessible", "Table of addressing information relevant to this entity's IP addresses.", is_table=True),
        _node("1.3.6.1.2.1.4.20.1", "ipAddrEntry", "IP-MIB", "SEQUENCE", "not-accessible", "Addressing information for one of this entity's IP addresses.", is_row=True),
        _node("1.3.6.1.2.1.4.20.1.1", "ipAdEntAddr", "IP-MIB", "IpAddress", "read-only", "IP address to which this entry's addressing information pertains."),
        _node("1.3.6.1.2.1.4.20.1.2", "ipAdEntIfIndex", "IP-MIB", "Integer32", "read-only", "Index value uniquely identifying the interface for this IP address."),
        _node("1.3.6.1.2.1.4.20.1.3", "ipAdEntNetMask", "IP-MIB", "IpAddress", "read-only", "Subnet mask associated with the IP address of this entry."),
        _node("1.3.6.1.2.1.4.22", "ipNetToMediaTable", "IP-MIB", "SEQUENCE", "not-accessible", "IP Address Translation table used for mapping from IP addresses to physical MAC addresses.", is_table=True),
        _node("1.3.6.1.2.1.4.22.1", "ipNetToMediaEntry", "IP-MIB", "SEQUENCE", "not-accessible", "Each entry contains one IpAddress to PhysAddress equivalence.", is_row=True),
        _node("1.3.6.1.2.1.4.22.1.1", "ipNetToMediaIfIndex", "IP-MIB", "Integer32", "read-create", "The interface on which this entry's equivalence is effective."),
        _node("1.3.6.1.2.1.4.22.1.2", "ipNetToMediaPhysAddress", "IP-MIB", "PhysAddress", "read-create", "The media-dependent physical (MAC) address."),
        _node("1.3.6.1.2.1.4.22.1.3", "ipNetToMediaNetAddress", "IP-MIB", "IpAddress", "read-create", "The IpAddress corresponding to the media-dependent physical address."),
        _node("1.3.6.1.2.1.4.22.1.4", "ipNetToMediaType", "IP-MIB", "Integer32", "read-create", "The type of mapping (other=1, invalid=2, dynamic=3, static=4)."),

        _node("1.3.6.1.2.1.4.24", "ipForward", "IP-FORWARD-MIB", "OBJECT-IDENTITY", "not-accessible", "CIDR multipath IP routing group."),
        _node("1.3.6.1.2.1.4.24.3", "ipCidrRouteNumber", "IP-FORWARD-MIB", "Gauge32", "read-only", "Number of current ipCidrRouteTable entries that are not invalid.", is_scalar=True),
        _node("1.3.6.1.2.1.4.24.4", "ipCidrRouteTable", "IP-FORWARD-MIB", "SEQUENCE", "not-accessible", "This entity's IP Routing table supporting CIDR and multipath routes.", is_table=True),
        _node("1.3.6.1.2.1.4.24.4.1", "ipCidrRouteEntry", "IP-FORWARD-MIB", "SEQUENCE", "not-accessible", "A particular route to a particular destination under a particular policy.", is_row=True),
        _node("1.3.6.1.2.1.4.24.4.1.1", "ipCidrRouteDest", "IP-FORWARD-MIB", "IpAddress", "read-only", "The destination IP address of this route."),
        _node("1.3.6.1.2.1.4.24.4.1.2", "ipCidrRouteMask", "IP-FORWARD-MIB", "IpAddress", "read-only", "Mask to be logically ANDed with the destination address."),
        _node("1.3.6.1.2.1.4.24.4.1.3", "ipCidrRouteTos", "IP-FORWARD-MIB", "Integer32", "read-only", "Policy/TOS specifier for this route."),
        _node("1.3.6.1.2.1.4.24.4.1.4", "ipCidrRouteNextHop", "IP-FORWARD-MIB", "IpAddress", "read-only", "On remote routes, the address of the next system en route."),
        _node("1.3.6.1.2.1.4.24.4.1.5", "ipCidrRouteIfIndex", "IP-FORWARD-MIB", "Integer32", "read-create", "IfIndex value identifying the local interface for the next hop."),
        _node("1.3.6.1.2.1.4.24.4.1.6", "ipCidrRouteType", "IP-FORWARD-MIB", "Integer32", "read-create", "The type of route (other=1, reject=2, local=3, remote=4)."),
        _node("1.3.6.1.2.1.4.24.4.1.7", "ipCidrRouteProto", "IP-FORWARD-MIB", "Integer32", "read-only", "The routing mechanism via which this route was learned."),
        _node("1.3.6.1.2.1.4.24.4.1.11", "ipCidrRouteMetric1", "IP-FORWARD-MIB", "Integer32", "read-create", "The primary routing metric for this route."),
        _node("1.3.6.1.2.1.4.24.4.1.16", "ipCidrRouteStatus", "IP-FORWARD-MIB", "RowStatus", "read-create", "The row status variable used to create, modify, or delete rows."),

        _node("1.3.6.1.2.1.6", "tcp", "TCP-MIB", "OBJECT-IDENTITY", "not-accessible", "TCP group."),
        _node("1.3.6.1.2.1.6.5", "tcpActiveOpens", "TCP-MIB", "Counter32", "read-only", "Number of times TCP connections have made a direct transition to SYN-SENT.", is_scalar=True),
        _node("1.3.6.1.2.1.6.6", "tcpPassiveOpens", "TCP-MIB", "Counter32", "read-only", "Number of times TCP connections have made a direct transition to SYN-RCVD.", is_scalar=True),
        _node("1.3.6.1.2.1.6.9", "tcpCurrEstab", "TCP-MIB", "Gauge32", "read-only", "Number of TCP connections whose current state is ESTABLISHED or CLOSE-WAIT.", is_scalar=True),
        _node("1.3.6.1.2.1.6.13", "tcpConnTable", "TCP-MIB", "SEQUENCE", "not-accessible", "A table containing TCP connection-specific information.", is_table=True),
        _node("1.3.6.1.2.1.6.13.1", "tcpConnEntry", "TCP-MIB", "SEQUENCE", "not-accessible", "Information about a particular current TCP connection.", is_row=True),
        _node("1.3.6.1.2.1.6.13.1.1", "tcpConnState", "TCP-MIB", "Integer32", "read-write", "The state of this TCP connection (5=established, 12=deleteTCB)."),
        _node("1.3.6.1.2.1.6.13.1.2", "tcpConnLocalAddress", "TCP-MIB", "IpAddress", "read-only", "The local IP address for this TCP connection."),
        _node("1.3.6.1.2.1.6.13.1.3", "tcpConnLocalPort", "TCP-MIB", "Integer32", "read-only", "The local port number for this TCP connection."),
        _node("1.3.6.1.2.1.6.13.1.4", "tcpConnRemAddress", "TCP-MIB", "IpAddress", "read-only", "The remote IP address for this TCP connection."),
        _node("1.3.6.1.2.1.6.13.1.5", "tcpConnRemPort", "TCP-MIB", "Integer32", "read-only", "The remote port number for this TCP connection."),

        _node("1.3.6.1.2.1.7", "udp", "UDP-MIB", "OBJECT-IDENTITY", "not-accessible", "UDP group."),
        _node("1.3.6.1.2.1.7.1", "udpInDatagrams", "UDP-MIB", "Counter32", "read-only", "Total number of UDP datagrams delivered to UDP users.", is_scalar=True),
        _node("1.3.6.1.2.1.7.2", "udpNoPorts", "UDP-MIB", "Counter32", "read-only", "Total number of received UDP datagrams for which there was no application.", is_scalar=True),
        _node("1.3.6.1.2.1.7.3", "udpInErrors", "UDP-MIB", "Counter32", "read-only", "Number of received UDP datagrams that could not be delivered.", is_scalar=True),
        _node("1.3.6.1.2.1.7.4", "udpOutDatagrams", "UDP-MIB", "Counter32", "read-only", "Total number of UDP datagrams sent from this entity.", is_scalar=True),
        _node("1.3.6.1.2.1.7.5", "udpTable", "UDP-MIB", "SEQUENCE", "not-accessible", "A table containing UDP listener information.", is_table=True),
        _node("1.3.6.1.2.1.7.5.1", "udpEntry", "UDP-MIB", "SEQUENCE", "not-accessible", "Information about a particular current UDP listener.", is_row=True),
        _node("1.3.6.1.2.1.7.5.1.1", "udpLocalAddress", "UDP-MIB", "IpAddress", "read-only", "The local IP address for this UDP listener."),
        _node("1.3.6.1.2.1.7.5.1.2", "udpLocalPort", "UDP-MIB", "Integer32", "read-only", "The local port number for this UDP listener."),

        _node("1.3.6.1.2.1.25", "host", "HOST-RESOURCES-MIB", "OBJECT-IDENTITY", "not-accessible", "Host Resources MIB root."),
        _node("1.3.6.1.2.1.25.1.1", "hrSystemUptime", "HOST-RESOURCES-MIB", "TimeTicks", "read-only", "Amount of time since this host was last initialized.", is_scalar=True),
        _node("1.3.6.1.2.1.25.1.2", "hrSystemDate", "HOST-RESOURCES-MIB", "OctetString", "read-write", "The host's notion of the local date and time of day.", is_scalar=True),
        _node("1.3.6.1.2.1.25.1.5", "hrSystemNumUsers", "HOST-RESOURCES-MIB", "Gauge32", "read-only", "Number of user sessions for which this host is storing state information.", is_scalar=True),
        _node("1.3.6.1.2.1.25.1.6", "hrSystemProcesses", "HOST-RESOURCES-MIB", "Gauge32", "read-only", "Number of process contexts currently loaded or running on this system.", is_scalar=True),
        _node("1.3.6.1.2.1.25.2.2", "hrMemorySize", "HOST-RESOURCES-MIB", "Integer32", "read-only", "Amount of physical read-write main memory, typically RAM, in KBytes.", is_scalar=True),
        _node("1.3.6.1.2.1.25.2.3", "hrStorageTable", "HOST-RESOURCES-MIB", "SEQUENCE", "not-accessible", "Table of logical storage areas on the host.", is_table=True),
        _node("1.3.6.1.2.1.25.2.3.1", "hrStorageEntry", "HOST-RESOURCES-MIB", "SEQUENCE", "not-accessible", "Conceptual entry for one logical storage area.", is_row=True),
        _node("1.3.6.1.2.1.25.2.3.1.1", "hrStorageIndex", "HOST-RESOURCES-MIB", "Integer32", "read-only", "Unique value for each logical storage area contained by the host."),
        _node("1.3.6.1.2.1.25.2.3.1.2", "hrStorageType", "HOST-RESOURCES-MIB", "ObjectIdentifier", "read-only", "Type of storage represented by this entry (RAM, virtual memory, fixed disk)."),
        _node("1.3.6.1.2.1.25.2.3.1.3", "hrStorageDescr", "HOST-RESOURCES-MIB", "DisplayString", "read-only", "Description of the type and instance of the storage described by this entry."),
        _node("1.3.6.1.2.1.25.2.3.1.4", "hrStorageAllocationUnits", "HOST-RESOURCES-MIB", "Integer32", "read-only", "Size in bytes of the data objects allocated from this pool."),
        _node("1.3.6.1.2.1.25.2.3.1.5", "hrStorageSize", "HOST-RESOURCES-MIB", "Integer32", "read-write", "Size of the storage represented by this entry, in allocation units."),
        _node("1.3.6.1.2.1.25.2.3.1.6", "hrStorageUsed", "HOST-RESOURCES-MIB", "Integer32", "read-only", "Amount of storage represented by this entry that is allocated, in allocation units."),
        _node("1.3.6.1.2.1.25.3.2.1.3", "hrDeviceDescr", "HOST-RESOURCES-MIB", "DisplayString", "read-only", "Textual description of this device, including manufacturer and model."),
        _node("1.3.6.1.2.1.25.3.3", "hrProcessorTable", "HOST-RESOURCES-MIB", "SEQUENCE", "not-accessible", "Table of processors contained by the host.", is_table=True),
        _node("1.3.6.1.2.1.25.3.3.1", "hrProcessorEntry", "HOST-RESOURCES-MIB", "SEQUENCE", "not-accessible", "Conceptual entry for one processor contained by the host.", is_row=True),
        _node("1.3.6.1.2.1.25.3.3.1.1", "hrProcessorFrwID", "HOST-RESOURCES-MIB", "ObjectIdentifier", "read-only", "Product ID of the firmware associated with the processor."),
        _node("1.3.6.1.2.1.25.3.3.1.2", "hrProcessorLoad", "HOST-RESOURCES-MIB", "Integer32", "read-only", "Average percentage of time that this processor was not idle over the last minute."),
        _node("1.3.6.1.2.1.25.6.3.1.2", "hrSWInstalledName", "HOST-RESOURCES-MIB", "DisplayString", "read-only", "Textual description of an installed piece of software."),

        _node("1.3.6.1.2.1.17", "dot1dBridge", "BRIDGE-MIB", "OBJECT-IDENTITY", "not-accessible", "IEEE 802.1D Bridge MIB root."),
        _node("1.3.6.1.2.1.17.1.1", "dot1dBaseBridgeAddress", "BRIDGE-MIB", "PhysAddress", "read-only", "The MAC address used by this bridge when it must be referred to in a unique fashion.", is_scalar=True),
        _node("1.3.6.1.2.1.17.1.2", "dot1dBaseNumPorts", "BRIDGE-MIB", "Integer32", "read-only", "The number of ports controlled by this bridging entity.", is_scalar=True),
        _node("1.3.6.1.2.1.17.1.4", "dot1dBasePortTable", "BRIDGE-MIB", "SEQUENCE", "not-accessible", "Table containing generic information about every port associated with this bridge.", is_table=True),
        _node("1.3.6.1.2.1.17.1.4.1", "dot1dBasePortEntry", "BRIDGE-MIB", "SEQUENCE", "not-accessible", "List of information for each port of the bridge.", is_row=True),
        _node("1.3.6.1.2.1.17.1.4.1.1", "dot1dBasePort", "BRIDGE-MIB", "Integer32", "read-only", "The port number of the port for which this entry contains bridge management information."),
        _node("1.3.6.1.2.1.17.1.4.1.2", "dot1dBasePortIfIndex", "BRIDGE-MIB", "Integer32", "read-only", "The value of the instance of the ifIndex object corresponding to this port."),
        _node("1.3.6.1.2.1.17.4.3", "dot1dTpFdbTable", "BRIDGE-MIB", "SEQUENCE", "not-accessible", "Table containing information about unicast entries for forwarding.", is_table=True),
        _node("1.3.6.1.2.1.17.4.3.1", "dot1dTpFdbEntry", "BRIDGE-MIB", "SEQUENCE", "not-accessible", "Information about a specific unicast MAC address.", is_row=True),
        _node("1.3.6.1.2.1.17.4.3.1.1", "dot1dTpFdbAddress", "BRIDGE-MIB", "PhysAddress", "read-only", "Unicast MAC address for which the bridge has forwarding information."),
        _node("1.3.6.1.2.1.17.4.3.1.2", "dot1dTpFdbPort", "BRIDGE-MIB", "Integer32", "read-only", "Port number of the port on which a frame from this source address has been seen."),
        _node("1.3.6.1.2.1.17.4.3.1.3", "dot1dTpFdbStatus", "BRIDGE-MIB", "Integer32", "read-only", "The status of this entry (other=1, invalid=2, learned=3, self=4, mgmt=5)."),

        _node("1.3.6.1.2.1.17.7", "qBridgeMIB", "Q-BRIDGE-MIB", "OBJECT-IDENTITY", "not-accessible", "IEEE 802.1Q VLAN Bridge MIB root."),
        _node("1.3.6.1.2.1.17.7.1.2.2", "dot1qTpFdbTable", "Q-BRIDGE-MIB", "SEQUENCE", "not-accessible", "Table containing VLAN-aware unicast forwarding entries.", is_table=True),
        _node("1.3.6.1.2.1.17.7.1.2.2.1", "dot1qTpFdbEntry", "Q-BRIDGE-MIB", "SEQUENCE", "not-accessible", "Information about a specific unicast MAC address in a VLAN.", is_row=True),
        _node("1.3.6.1.2.1.17.7.1.2.2.1.1", "dot1qTpFdbAddress", "Q-BRIDGE-MIB", "PhysAddress", "not-accessible", "Unicast MAC address for which the device has forwarding information."),
        _node("1.3.6.1.2.1.17.7.1.2.2.1.2", "dot1qTpFdbPort", "Q-BRIDGE-MIB", "Integer32", "read-only", "Port number on which frames from this source MAC address have been seen."),
        _node("1.3.6.1.2.1.17.7.1.2.2.1.3", "dot1qTpFdbStatus", "Q-BRIDGE-MIB", "Integer32", "read-only", "Status of the VLAN forwarding database entry."),
        _node("1.3.6.1.2.1.17.7.1.4.3", "dot1qVlanStaticTable", "Q-BRIDGE-MIB", "SEQUENCE", "not-accessible", "Table containing static configuration information for each VLAN.", is_table=True),
        _node("1.3.6.1.2.1.17.7.1.4.3.1", "dot1qVlanStaticEntry", "Q-BRIDGE-MIB", "SEQUENCE", "not-accessible", "Static configuration information for a single VLAN.", is_row=True),
        _node("1.3.6.1.2.1.17.7.1.4.3.1.1", "dot1qVlanStaticName", "Q-BRIDGE-MIB", "DisplayString", "read-create", "Administratively assigned string providing a name for this VLAN."),
        _node("1.3.6.1.2.1.17.7.1.4.3.1.5", "dot1qVlanStaticRowStatus", "Q-BRIDGE-MIB", "RowStatus", "read-create", "Status of the static VLAN entry."),
        _node("1.3.6.1.2.1.17.7.1.4.5.1.1", "dot1qPvid", "Q-BRIDGE-MIB", "Gauge32", "read-write", "The PVID (native VLAN ID) assigned to untagged frames received on this port."),

        _node("1.3.6.1.4.1.9.9.109", "ciscoProcessMIB", "CISCO-PROCESS-MIB", "OBJECT-IDENTITY", "not-accessible", "Cisco Process and CPU utilization MIB."),
        _node("1.3.6.1.4.1.9.9.109.1.1.1", "cpmCPUTotalTable", "CISCO-PROCESS-MIB", "SEQUENCE", "not-accessible", "Table of overall CPU statistics.", is_table=True),
        _node("1.3.6.1.4.1.9.9.109.1.1.1.1", "cpmCPUTotalEntry", "CISCO-PROCESS-MIB", "SEQUENCE", "not-accessible", "Overall CPU information for a single processor.", is_row=True),
        _node("1.3.6.1.4.1.9.9.109.1.1.1.1.2", "cpmCPUTotalPhysicalIndex", "CISCO-PROCESS-MIB", "Integer32", "read-only", "EntPhysicalIndex of the physical entity for this CPU."),
        _node("1.3.6.1.4.1.9.9.109.1.1.1.1.3", "cpmCPUTotal5sec", "CISCO-PROCESS-MIB", "Gauge32", "read-only", "Overall CPU busy percentage in the last 5 second period.", status="deprecated"),
        _node("1.3.6.1.4.1.9.9.109.1.1.1.1.4", "cpmCPUTotal1min", "CISCO-PROCESS-MIB", "Gauge32", "read-only", "Overall CPU busy percentage in the last 1 minute period.", status="deprecated"),
        _node("1.3.6.1.4.1.9.9.109.1.1.1.1.5", "cpmCPUTotal5min", "CISCO-PROCESS-MIB", "Gauge32", "read-only", "Overall CPU busy percentage in the last 5 minute period.", status="deprecated"),
        _node("1.3.6.1.4.1.9.9.109.1.1.1.1.6", "cpmCPUTotal5secRev", "CISCO-PROCESS-MIB", "Gauge32", "read-only", "Revised overall CPU busy percentage in the last 5 second period."),
        _node("1.3.6.1.4.1.9.9.109.1.1.1.1.7", "cpmCPUTotal1minRev", "CISCO-PROCESS-MIB", "Gauge32", "read-only", "Revised overall CPU busy percentage in the last 1 minute period."),
        _node("1.3.6.1.4.1.9.9.109.1.1.1.1.8", "cpmCPUTotal5minRev", "CISCO-PROCESS-MIB", "Gauge32", "read-only", "Revised overall CPU busy percentage in the last 5 minute period."),
        _node("1.3.6.1.4.1.9.9.109.2.0.1", "cpmCPURisingThreshold", "CISCO-PROCESS-MIB", "NOTIFICATION-TYPE", "accessible-for-notify", "Notification sent when CPU usage rises above configured threshold."),

        _node("1.3.6.1.4.1.9.9.48", "ciscoMemoryPoolMIB", "CISCO-MEMORY-POOL-MIB", "OBJECT-IDENTITY", "not-accessible", "Cisco Memory Pool MIB."),
        _node("1.3.6.1.4.1.9.9.48.1.1", "ciscoMemoryPoolTable", "CISCO-MEMORY-POOL-MIB", "SEQUENCE", "not-accessible", "Table of memory pool monitoring entries.", is_table=True),
        _node("1.3.6.1.4.1.9.9.48.1.1.1", "ciscoMemoryPoolEntry", "CISCO-MEMORY-POOL-MIB", "SEQUENCE", "not-accessible", "Entry containing memory pool statistics.", is_row=True),
        _node("1.3.6.1.4.1.9.9.48.1.1.1.2", "ciscoMemoryPoolName", "CISCO-MEMORY-POOL-MIB", "DisplayString", "read-only", "Textual name of the memory pool (e.g., Processor, I/O)."),
        _node("1.3.6.1.4.1.9.9.48.1.1.1.3", "ciscoMemoryPoolAlternate", "CISCO-MEMORY-POOL-MIB", "Integer32", "read-only", "Indicates whether or not this memory pool has an alternate pool."),
        _node("1.3.6.1.4.1.9.9.48.1.1.1.4", "ciscoMemoryPoolValid", "CISCO-MEMORY-POOL-MIB", "TruthValue", "read-only", "Indicates whether remaining pool objects contain valid data (1=true)."),
        _node("1.3.6.1.4.1.9.9.48.1.1.1.5", "ciscoMemoryPoolUsed", "CISCO-MEMORY-POOL-MIB", "Gauge32", "read-only", "Number of bytes from the memory pool currently in use."),
        _node("1.3.6.1.4.1.9.9.48.1.1.1.6", "ciscoMemoryPoolFree", "CISCO-MEMORY-POOL-MIB", "Gauge32", "read-only", "Number of bytes from the memory pool currently unused."),
        _node("1.3.6.1.4.1.9.9.48.1.1.1.7", "ciscoMemoryPoolLargestFree", "CISCO-MEMORY-POOL-MIB", "Gauge32", "read-only", "Largest number of contiguous bytes currently available in this pool."),

        _node("1.3.6.1.4.1.9.9.96", "ciscoConfigCopyMIB", "CISCO-CONFIG-COPY-MIB", "OBJECT-IDENTITY", "not-accessible", "Cisco Configuration Copy MIB."),
        _node("1.3.6.1.4.1.9.9.96.1.1.1", "ccCopyTable", "CISCO-CONFIG-COPY-MIB", "SEQUENCE", "not-accessible", "Table of config-copy requests.", is_table=True),
        _node("1.3.6.1.4.1.9.9.96.1.1.1.1", "ccCopyEntry", "CISCO-CONFIG-COPY-MIB", "SEQUENCE", "not-accessible", "A config-copy request entry.", is_row=True),
        _node("1.3.6.1.4.1.9.9.96.1.1.1.1.2", "ccCopyProtocol", "CISCO-CONFIG-COPY-MIB", "Integer32", "read-create", "Protocol to be used for any copy (1=tftp, 2=ftp, 3=rcp, 4=scp, 5=sftp)."),
        _node("1.3.6.1.4.1.9.9.96.1.1.1.1.3", "ccCopySourceFileType", "CISCO-CONFIG-COPY-MIB", "Integer32", "read-create", "Type of file to copy from (1=networkFile, 3=startupConfig, 4=runningConfig)."),
        _node("1.3.6.1.4.1.9.9.96.1.1.1.1.4", "ccCopyDestFileType", "CISCO-CONFIG-COPY-MIB", "Integer32", "read-create", "Type of file to copy to (1=networkFile, 3=startupConfig, 4=runningConfig)."),
        _node("1.3.6.1.4.1.9.9.96.1.1.1.1.5", "ccCopyServerAddress", "CISCO-CONFIG-COPY-MIB", "IpAddress", "read-create", "IP address of the TFTP/FTP/SCP server."),
        _node("1.3.6.1.4.1.9.9.96.1.1.1.1.6", "ccCopyFileName", "CISCO-CONFIG-COPY-MIB", "DisplayString", "read-create", "File name (including path, if applicable) on the network server."),
        _node("1.3.6.1.4.1.9.9.96.1.1.1.1.10", "ccCopyState", "CISCO-CONFIG-COPY-MIB", "Integer32", "read-only", "State of this config-copy request (1=waiting, 2=running, 3=successful, 4=failed)."),
        _node("1.3.6.1.4.1.9.9.96.1.1.1.1.14", "ccCopyEntryRowStatus", "CISCO-CONFIG-COPY-MIB", "RowStatus", "read-create", "Status of this table entry."),

        _node("1.3.6.1.4.1.9.9.16", "ciscoPingMIB", "CISCO-PING-MIB", "OBJECT-IDENTITY", "not-accessible", "Cisco Ping MIB for initiating remote proxy pings."),
        _node("1.3.6.1.4.1.9.9.16.1.1", "ciscoPingTable", "CISCO-PING-MIB", "SEQUENCE", "not-accessible", "Table of ping request entries.", is_table=True),
        _node("1.3.6.1.4.1.9.9.16.1.1.1", "ciscoPingEntry", "CISCO-PING-MIB", "SEQUENCE", "not-accessible", "A ping request entry.", is_row=True),
        _node("1.3.6.1.4.1.9.9.16.1.1.1.2", "ciscoPingProtocol", "CISCO-PING-MIB", "Integer32", "read-create", "Protocol to use (1=ip)."),
        _node("1.3.6.1.4.1.9.9.16.1.1.1.3", "ciscoPingAddress", "CISCO-PING-MIB", "OctetString", "read-create", "Address of the device to be pinged."),
        _node("1.3.6.1.4.1.9.9.16.1.1.1.4", "ciscoPingPacketCount", "CISCO-PING-MIB", "Integer32", "read-create", "Number of ping packets to send to the target."),
        _node("1.3.6.1.4.1.9.9.16.1.1.1.5", "ciscoPingPacketSize", "CISCO-PING-MIB", "Integer32", "read-create", "Size of ping packets to send to the target in octets."),
        _node("1.3.6.1.4.1.9.9.16.1.1.1.6", "ciscoPingPacketTimeout", "CISCO-PING-MIB", "Integer32", "read-create", "Timeout in milliseconds to wait for each reply."),
        _node("1.3.6.1.4.1.9.9.16.1.1.1.9", "ciscoPingSentPackets", "CISCO-PING-MIB", "Counter32", "read-only", "Number of ping packets sent to the target in this sequence."),
        _node("1.3.6.1.4.1.9.9.16.1.1.1.10", "ciscoPingReceivedPackets", "CISCO-PING-MIB", "Counter32", "read-only", "Number of ping packets received from the target in this sequence."),
        _node("1.3.6.1.4.1.9.9.16.1.1.1.11", "ciscoPingMinRtt", "CISCO-PING-MIB", "Integer32", "read-only", "Minimum round trip time of all packets received in milliseconds."),
        _node("1.3.6.1.4.1.9.9.16.1.1.1.12", "ciscoPingAvgRtt", "CISCO-PING-MIB", "Integer32", "read-only", "Average round trip time of all packets received in milliseconds."),
        _node("1.3.6.1.4.1.9.9.16.1.1.1.13", "ciscoPingMaxRtt", "CISCO-PING-MIB", "Integer32", "read-only", "Maximum round trip time of all packets received in milliseconds."),
        _node("1.3.6.1.4.1.9.9.16.1.1.1.14", "ciscoPingCompleted", "CISCO-PING-MIB", "TruthValue", "read-only", "Indicates whether the ping sequence has completed (1=true)."),
        _node("1.3.6.1.4.1.9.9.16.1.1.1.15", "ciscoPingEntryOwner", "CISCO-PING-MIB", "DisplayString", "read-create", "Entity that configured this entry."),
        _node("1.3.6.1.4.1.9.9.16.1.1.1.16", "ciscoPingEntryStatus", "CISCO-PING-MIB", "RowStatus", "read-create", "Status of this table entry (4=createAndGo, 1=active, 6=destroy)."),

        _node("1.3.6.1.4.1.9.9.387", "ciscoNetflowMIB", "CISCO-NETFLOW-MIB", "OBJECT-IDENTITY", "not-accessible", "Cisco NetFlow MIB for remote NetFlow configuration."),
        _node("1.3.6.1.4.1.9.9.387.1.1", "cnfCollectorInfo", "CISCO-NETFLOW-MIB", "OBJECT-IDENTITY", "not-accessible", "NetFlow collector configuration information."),
        _node("1.3.6.1.4.1.9.9.387.1.1.1", "cnfCIProtocolVersion", "CISCO-NETFLOW-MIB", "Integer32", "read-write", "NetFlow export protocol version (5=v5, 9=v9).", is_scalar=True),
        _node("1.3.6.1.4.1.9.9.387.1.1.2", "cnfCollectorTable", "CISCO-NETFLOW-MIB", "SEQUENCE", "not-accessible", "Table of configured NetFlow collectors.", is_table=True),
        _node("1.3.6.1.4.1.9.9.387.1.1.2.1", "cnfCollectorEntry", "CISCO-NETFLOW-MIB", "SEQUENCE", "not-accessible", "Entry representing a NetFlow collector destination.", is_row=True),
        _node("1.3.6.1.4.1.9.9.387.1.1.2.1.2", "cnfCollectorAddress", "CISCO-NETFLOW-MIB", "IpAddress", "read-create", "IP address of the NetFlow collector."),
        _node("1.3.6.1.4.1.9.9.387.1.1.2.1.3", "cnfCollectorPort", "CISCO-NETFLOW-MIB", "Gauge32", "read-create", "UDP port number of the NetFlow collector."),
        _node("1.3.6.1.4.1.9.9.387.1.1.2.1.4", "cnfCollectorStatus", "CISCO-NETFLOW-MIB", "RowStatus", "read-create", "RowStatus for this NetFlow collector entry."),
        _node("1.3.6.1.4.1.9.9.387.1.2.1.1.1", "cnfIfNetFlowEnable", "CISCO-NETFLOW-MIB", "Integer32", "read-write", "Controls NetFlow ingress/egress enablement per interface."),
        _node("1.3.6.1.4.1.9.9.387.1.3.1", "cnfActiveTimeout", "CISCO-NETFLOW-MIB", "Gauge32", "read-write", "Active flow cache timeout in minutes.", is_scalar=True),
        _node("1.3.6.1.4.1.9.9.387.1.3.2", "cnfInactiveTimeout", "CISCO-NETFLOW-MIB", "Gauge32", "read-write", "Inactive flow cache timeout in seconds.", is_scalar=True),

        _node("1.3.6.1.4.1.9.9.23", "ciscoCdpMIB", "CISCO-CDP-MIB", "OBJECT-IDENTITY", "not-accessible", "Cisco Discovery Protocol MIB."),
        _node("1.3.6.1.4.1.9.9.23.1.1.1", "cdpInterfaceEntry", "CISCO-CDP-MIB", "SEQUENCE", "not-accessible", "Interface entry for CDP status.", is_row=True),
        _node("1.3.6.1.4.1.9.9.23.1.1.1.1", "cdpInterfaceIfIndex", "CISCO-CDP-MIB", "Integer32", "not-accessible", "IfIndex value of the local interface."),
        _node("1.3.6.1.4.1.9.9.23.1.1.1.2", "cdpInterfaceEnable", "CISCO-CDP-MIB", "TruthValue", "read-write", "Indicates whether CDP is enabled on this interface."),
        _node("1.3.6.1.4.1.9.9.23.1.2.1", "cdpCacheTable", "CISCO-CDP-MIB", "SEQUENCE", "not-accessible", "Table containing cached neighbor CDP information.", is_table=True),
        _node("1.3.6.1.4.1.9.9.23.1.2.1.1", "cdpCacheEntry", "CISCO-CDP-MIB", "SEQUENCE", "not-accessible", "Entry describing a discovered CDP neighbor.", is_row=True),
        _node("1.3.6.1.4.1.9.9.23.1.2.1.1.4", "cdpCacheAddress", "CISCO-CDP-MIB", "OctetString", "read-only", "Network-layer address of the CDP neighbor."),
        _node("1.3.6.1.4.1.9.9.23.1.2.1.1.5", "cdpCacheVersion", "CISCO-CDP-MIB", "DisplayString", "read-only", "Software version string reported by the CDP neighbor."),
        _node("1.3.6.1.4.1.9.9.23.1.2.1.1.6", "cdpCacheDeviceId", "CISCO-CDP-MIB", "DisplayString", "read-only", "Device-ID string identifying the CDP neighbor."),
        _node("1.3.6.1.4.1.9.9.23.1.2.1.1.7", "cdpCacheDevicePort", "CISCO-CDP-MIB", "DisplayString", "read-only", "Port ID on the neighbor device connected to the local interface."),
        _node("1.3.6.1.4.1.9.9.23.1.2.1.1.8", "cdpCachePlatform", "CISCO-CDP-MIB", "DisplayString", "read-only", "Hardware platform string of the CDP neighbor."),
        _node("1.3.6.1.4.1.9.9.23.1.3.1", "cdpGlobalRun", "CISCO-CDP-MIB", "TruthValue", "read-write", "Indicates whether CDP is globally enabled on this device.", is_scalar=True),

        _node("1.3.6.1.4.1.9.9.6", "ciscoTcpMIB", "CISCO-TCP-MIB", "OBJECT-IDENTITY", "not-accessible", "Cisco TCP Extensions MIB."),
        _node("1.3.6.1.4.1.9.9.6.1.1", "ciscoTcpConnTable", "CISCO-TCP-MIB", "SEQUENCE", "not-accessible", "Table containing Cisco-specific TCP connection counters.", is_table=True),
        _node("1.3.6.1.4.1.9.9.6.1.1.1", "ciscoTcpConnEntry", "CISCO-TCP-MIB", "SEQUENCE", "not-accessible", "Cisco-specific metrics for a TCP connection.", is_row=True),
        _node("1.3.6.1.4.1.9.9.6.1.1.1.1", "ciscoTcpConnInBytes", "CISCO-TCP-MIB", "Counter32", "read-only", "Number of bytes received for this TCP connection."),
        _node("1.3.6.1.4.1.9.9.6.1.1.1.2", "ciscoTcpConnOutBytes", "CISCO-TCP-MIB", "Counter32", "read-only", "Number of bytes transmitted for this TCP connection."),
        _node("1.3.6.1.4.1.9.9.6.1.1.1.3", "ciscoTcpConnInPkts", "CISCO-TCP-MIB", "Counter32", "read-only", "Number of segments received for this TCP connection."),
        _node("1.3.6.1.4.1.9.9.6.1.1.1.4", "ciscoTcpConnOutPkts", "CISCO-TCP-MIB", "Counter32", "read-only", "Number of segments transmitted for this TCP connection."),
        _node("1.3.6.1.4.1.9.9.6.1.1.1.5", "ciscoTcpConnElapsed", "CISCO-TCP-MIB", "TimeTicks", "read-only", "Elapsed time since this TCP connection was established."),
        _node("1.3.6.1.4.1.9.9.6.1.1.1.6", "ciscoTcpConnSRTT", "CISCO-TCP-MIB", "Integer32", "read-only", "Smoothed round-trip time for this TCP connection in milliseconds."),

        _node("1.3.6.1.4.1.9.2.1", "lsystem", "OLD-CISCO-SYS-MIB", "OBJECT-IDENTITY", "not-accessible", "Legacy Cisco IOS local system group."),
        _node("1.3.6.1.4.1.9.2.1.1", "romId", "OLD-CISCO-SYS-MIB", "DisplayString", "read-only", "Bootstrap monitor version string.", is_scalar=True),
        _node("1.3.6.1.4.1.9.2.1.2", "whyReload", "OLD-CISCO-SYS-MIB", "DisplayString", "read-only", "Reason why the system was last reloaded.", is_scalar=True),
        _node("1.3.6.1.4.1.9.2.1.3", "hostName", "OLD-CISCO-SYS-MIB", "DisplayString", "read-only", "Configured IOS host name.", is_scalar=True),
        _node("1.3.6.1.4.1.9.2.1.4", "domainName", "OLD-CISCO-SYS-MIB", "DisplayString", "read-only", "Configured IOS domain name.", is_scalar=True),
        _node("1.3.6.1.4.1.9.2.1.5", "authAddr", "OLD-CISCO-SYS-MIB", "IpAddress", "read-only", "IP address of the host that sent the last invalid community string.", is_scalar=True),
        _node("1.3.6.1.4.1.9.2.1.8", "bufferNoMem", "OLD-CISCO-SYS-MIB", "Counter32", "read-only", "Count of times a buffer allocation failed due to insufficient memory.", is_scalar=True),
        _node("1.3.6.1.4.1.9.2.1.46", "freeMem", "OLD-CISCO-SYS-MIB", "Integer32", "read-only", "Bytes of free processor memory remaining.", is_scalar=True),
        _node("1.3.6.1.4.1.9.2.1.50", "netConfigAddr", "OLD-CISCO-SYS-MIB", "IpAddress", "read-only", "IP address of the host that supplied the network configuration.", is_scalar=True),
        _node("1.3.6.1.4.1.9.2.1.53", "writeMem", "OLD-CISCO-SYS-MIB", "Integer32", "read-write", "Write running configuration to non-volatile memory when set to non-zero.", is_scalar=True),
        _node("1.3.6.1.4.1.9.2.1.54", "writeNet", "OLD-CISCO-SYS-MIB", "DisplayString", "read-write", "Write running configuration to network TFTP host specified by filename.", is_scalar=True),
        _node("1.3.6.1.4.1.9.2.1.56", "avgBusy1", "OLD-CISCO-CPU-MIB", "Integer32", "read-only", "1-minute exponentially-decayed moving average of CPU busy percentage.", is_scalar=True),
        _node("1.3.6.1.4.1.9.2.1.57", "avgBusy5", "OLD-CISCO-CPU-MIB", "Integer32", "read-only", "5-minute exponentially-decayed moving average of CPU busy percentage.", is_scalar=True),
        _node("1.3.6.1.4.1.9.2.1.58", "busyPer", "OLD-CISCO-CPU-MIB", "Integer32", "read-only", "CPU busy percentage in the last 5 second period.", is_scalar=True),

        _node("1.3.6.1.4.1.311.1.3", "dhcpMIB", "DHCP-MIB", "OBJECT-IDENTITY", "not-accessible", "Microsoft DHCP Server MIB root."),
        _node("1.3.6.1.4.1.311.1.3.1", "dhcpPar", "DHCP-MIB", "OBJECT-IDENTITY", "not-accessible", "DHCP Server global parameters and packet counters."),
        _node("1.3.6.1.4.1.311.1.3.1.1", "parDhcpStartTime", "DHCP-MIB", "DisplayString", "read-only", "Start time of the DHCP server service.", is_scalar=True),
        _node("1.3.6.1.4.1.311.1.3.1.2", "parDhcpTotalNoOfDiscovers", "DHCP-MIB", "Counter32", "read-only", "Total number of DHCPDISCOVER packets received.", is_scalar=True),
        _node("1.3.6.1.4.1.311.1.3.1.3", "parDhcpTotalNoOfRequests", "DHCP-MIB", "Counter32", "read-only", "Total number of DHCPREQUEST packets received.", is_scalar=True),
        _node("1.3.6.1.4.1.311.1.3.1.4", "parDhcpTotalNoOfReleases", "DHCP-MIB", "Counter32", "read-only", "Total number of DHCPRELEASE packets received.", is_scalar=True),
        _node("1.3.6.1.4.1.311.1.3.1.5", "parDhcpTotalNoOfOffers", "DHCP-MIB", "Counter32", "read-only", "Total number of DHCPOFFER packets sent.", is_scalar=True),
        _node("1.3.6.1.4.1.311.1.3.1.6", "parDhcpTotalNoOfAcks", "DHCP-MIB", "Counter32", "read-only", "Total number of DHCPACK packets sent.", is_scalar=True),
        _node("1.3.6.1.4.1.311.1.3.1.7", "parDhcpTotalNoOfNacks", "DHCP-MIB", "Counter32", "read-only", "Total number of DHCPNAK packets sent.", is_scalar=True),
        _node("1.3.6.1.4.1.311.1.3.1.8", "parDhcpTotalNoOfDeclines", "DHCP-MIB", "Counter32", "read-only", "Total number of DHCPDECLINE packets received.", is_scalar=True),
        _node("1.3.6.1.4.1.311.1.3.2.1", "scopeTable", "DHCP-MIB", "SEQUENCE", "not-accessible", "Table of configured DHCP server scopes.", is_table=True),
        _node("1.3.6.1.4.1.311.1.3.2.1.1", "scopeEntry", "DHCP-MIB", "SEQUENCE", "not-accessible", "Row representing utilization statistics for one DHCP scope.", is_row=True),
        _node("1.3.6.1.4.1.311.1.3.2.1.1.1", "subnetAdd", "DHCP-MIB", "IpAddress", "read-only", "Subnet network address of this DHCP scope."),
        _node("1.3.6.1.4.1.311.1.3.2.1.1.2", "noAddInUse", "DHCP-MIB", "Gauge32", "read-only", "Number of IP addresses currently leased in this DHCP scope."),
        _node("1.3.6.1.4.1.311.1.3.2.1.1.3", "noAddFree", "DHCP-MIB", "Gauge32", "read-only", "Number of IP addresses currently available in this DHCP scope."),
        _node("1.3.6.1.4.1.311.1.3.2.1.1.4", "noPendingOffers", "DHCP-MIB", "Gauge32", "read-only", "Number of pending DHCPOFFER leases in this scope."),
    )


BUILTIN_MIB_MODULES: tuple[MibModule, ...] = _build_builtin_modules()
BUILTIN_MIB_NODES: tuple[MibNode, ...] = _build_builtin_nodes()


class MibDatabase:
    """ฐานข้อมูลโครงสร้างต้นไม้ MIB แบบในหน่วยความจำ"""

    def __init__(
        self,
        nodes: Sequence[MibNode] | None = None,
        modules: Sequence[MibModule] | None = None,
    ) -> None:
        self._modules: dict[str, MibModule] = {}
        self._modules_ci: dict[str, str] = {}
        self._nodes: dict[tuple[int, ...], MibNode] = {}
        self._nodes_by_str: dict[str, MibNode] = {}
        self._by_name: dict[str, list[MibNode]] = {}

        for mod in modules if modules is not None else BUILTIN_MIB_MODULES:
            self._modules[mod.name] = mod
            self._modules_ci[mod.name.lower()] = mod.name

        seed_nodes = nodes if nodes is not None else BUILTIN_MIB_NODES
        for node in seed_nodes:
            self._nodes[node.oid] = node

        self._rebuild_tree()

    def _infer_module_for_oid(self, oid: tuple[int, ...]) -> str:
        best_mod = "RFC1213-MIB"
        best_len = 0
        for mod in self._modules.values():
            for root_str in mod.root_oids:
                root_t = parse_oid(root_str)
                if (
                    len(oid) >= len(root_t)
                    and oid[: len(root_t)] == root_t
                    and len(root_t) > best_len
                ):
                    best_len = len(root_t)
                    best_mod = mod.name
        return best_mod

    def _rebuild_tree(self) -> None:
        existing_oids = list(self._nodes.keys())
        for oid in existing_oids:
            for length in range(2, len(oid)):
                anc = oid[:length]
                if anc not in self._nodes:
                    anc_str = format_oid(anc)
                    mod_name = self._infer_module_for_oid(anc)
                    self._nodes[anc] = MibNode(
                        oid=anc,
                        oid_str=anc_str,
                        name=f"node_{anc[-1]}",
                        module=mod_name,
                        syntax="OBJECT-IDENTITY",
                        access="not-accessible",
                        status="current",
                        description=f"Intermediate MIB branch node {anc_str}.",
                    )

        children_map: dict[tuple[int, ...], list[str]] = {
            oid: [] for oid in self._nodes
        }
        for oid, node in self._nodes.items():
            if len(oid) > 2:
                parent_oid = oid[:-1]
                if parent_oid in children_map:
                    children_map[parent_oid].append(node.oid_str)

        updated_nodes: dict[tuple[int, ...], MibNode] = {}
        self._nodes_by_str.clear()
        self._by_name.clear()
        for oid in sorted(self._nodes):
            node = self._nodes[oid]
            parent_str = (
                format_oid(oid[:-1])
                if len(oid) > 2 and oid[:-1] in self._nodes
                else ""
            )
            child_list = tuple(sorted(children_map.get(oid, []), key=parse_oid))
            final_node = replace(
                node, parent_oid=parent_str, children_oids=child_list
            )
            updated_nodes[oid] = final_node
            self._nodes_by_str[final_node.oid_str] = final_node
            self._by_name.setdefault(final_node.name.lower(), []).append(final_node)

        self._nodes = updated_nodes

        for mod_name, mod in list(self._modules.items()):
            count = len(self.list_module_nodes(mod_name, include_related=False))
            self._modules[mod_name] = replace(mod, node_count=count)

    def register_module(self, module: MibModule) -> None:
        """ลงทะเบียนหรืออัปเดตโมดูล MIB ใหม่"""
        self._modules[module.name] = module
        self._modules_ci[module.name.lower()] = module.name
        self._rebuild_tree()

    def register_node(self, node: MibNode) -> None:
        """ลงทะเบียนหรืออัปเดตโหนด MIB ใหม่"""
        self._nodes[node.oid] = node
        self._rebuild_tree()

    def list_modules(self) -> list[MibModule]:
        """แสดงรายชื่อโมดูล MIB ทั้งหมดเรียงตามตัวอักษร"""
        return sorted(self._modules.values(), key=lambda m: m.name)

    def get_module(self, name: str) -> MibModule | None:
        """ค้นหาโมดูล MIB จากชื่อ (ไม่คำนึงถึงตัวพิมพ์ใหญ่/เล็ก)"""
        if not name:
            return None
        canonical = self._modules_ci.get(name.strip().lower())
        if canonical is None:
            return None
        return self._modules.get(canonical)

    def get_module_root_oids(self, module_name: str) -> tuple[str, ...]:
        """คืน root OIDs ของโมดูลที่ระบุ"""
        mod = self.get_module(module_name)
        return mod.root_oids if mod is not None else ()

    def list_module_nodes(
        self, module_name: str, *, include_related: bool = True
    ) -> list[MibNode]:
        """แสดงรายการโหนดทั้งหมดภายใต้โมดูลที่ระบุ"""
        mod = self.get_module(module_name)
        if mod is None:
            return []
        direct = [n for n in self._nodes.values() if n.module == mod.name]
        if not include_related or not mod.related_root_oids:
            return sorted(direct, key=lambda n: n.oid)
        seen = {n.oid for n in direct}
        result = list(direct)
        root_tuples = tuple(parse_oid(r) for r in mod.related_root_oids)
        for node in self._nodes.values():
            if node.oid in seen:
                continue
            if any(
                len(node.oid) >= len(rt) and node.oid[: len(rt)] == rt
                for rt in root_tuples
            ):
                seen.add(node.oid)
                result.append(node)
        return sorted(result, key=lambda n: n.oid)

    def resolve_oid(
        self,
        oid: str | Sequence[int],
        *,
        strict: bool = False,
    ) -> tuple[MibNode | None, tuple[int, ...]]:
        """หาโหนดที่ตรงที่สุดแบบ longest-prefix พร้อมส่วน instance suffix"""
        try:
            parsed = parse_oid(oid)
        except SnmpCodecError:
            if strict:
                raise
            return None, ()
        for length in range(len(parsed), 1, -1):
            candidate = parsed[:length]
            node = self._nodes.get(candidate)
            if node is not None:
                return node, parsed[length:]
        return None, ()

    def resolve_name(self, name: str, module: str | None = None) -> MibNode | None:
        """ค้นหาโหนด MIB จากชื่อวัตถุ (รองรับ MODULE::object และ index suffix)"""
        if not isinstance(name, str) or not name.strip():
            return None
        cleaned = name.strip()
        target_mod = module
        if "::" in cleaned:
            mod_part, obj_part = cleaned.split("::", 1)
            target_mod = mod_part.strip()
            cleaned = obj_part.strip()
        if "." in cleaned:
            base_name, suffix = cleaned.split(".", 1)
            if all(seg.isdigit() for seg in suffix.split(".") if seg):
                cleaned = base_name
        candidates = self._by_name.get(cleaned.lower(), [])
        if not candidates:
            return None
        if target_mod:
            mod = self.get_module(target_mod)
            if mod is None:
                return None
            for cand in candidates:
                if cand.module == mod.name:
                    return cand
            return None
        return candidates[0]

    def get_node(
        self,
        oid_or_name: str | Sequence[int],
        *,
        exact: bool = True,
    ) -> MibNode | None:
        """ดึงข้อมูลโหนดจาก OID หรือชื่อ"""
        if isinstance(oid_or_name, str):
            cleaned = oid_or_name.strip()
            if not cleaned:
                return None
            if cleaned.lstrip(".").replace(".", "").isdigit():
                try:
                    parsed = parse_oid(cleaned)
                except SnmpCodecError:
                    return None
                if exact:
                    return self._nodes.get(parsed)
                node, _ = self.resolve_oid(parsed)
                return node
            return self.resolve_name(cleaned)
        try:
            parsed = parse_oid(oid_or_name)
        except SnmpCodecError:
            return None
        if exact:
            return self._nodes.get(parsed)
        node, _ = self.resolve_oid(parsed)
        return node

    def oid_to_name(self, oid: str | Sequence[int], *, qualified: bool = True) -> str:
        """แปล OID เป็นชื่อที่อ่านง่าย"""
        parsed = parse_oid(oid)
        node, suffix = self.resolve_oid(parsed)
        if node is None:
            return format_oid(parsed)
        base = node.qualified_name if qualified else node.name
        if suffix:
            return f"{base}.{'.'.join(str(x) for x in suffix)}"
        return base

    def name_to_oid(
        self,
        name: str,
        module: str | None = None,
        *,
        scalar_instance: bool = False,
    ) -> str | None:
        """แปลชื่อวัตถุเป็น OID สตริง"""
        node = self.resolve_name(name, module=module)
        if node is None:
            return None
        if scalar_instance and node.is_scalar:
            return f"{node.oid_str}.0"
        return node.oid_str

    def get_parent(self, oid: str | Sequence[int]) -> MibNode | None:
        """ดึงโหนดแม่ของ OID ที่ระบุ"""
        node = self.get_node(oid, exact=False)
        if node is None or not node.parent_oid:
            return None
        return self._nodes_by_str.get(node.parent_oid)

    def get_children(self, oid: str | Sequence[int]) -> list[MibNode]:
        """ดึงรายการโหนดลูกโดยตรงของ OID ที่ระบุ"""
        node = self.get_node(oid, exact=True)
        if node is None:
            return []
        children: list[MibNode] = []
        for child_oid in node.children_oids:
            child = self._nodes_by_str.get(child_oid)
            if child is not None:
                children.append(child)
        return children

    def get_subtree(self, root_oid: str | Sequence[int]) -> list[MibNode]:
        """ดึงโหนดทั้งหมดภายใต้ root_oid"""
        root_tuple = parse_oid(root_oid)
        return [
            self._nodes[oid]
            for oid in sorted(self._nodes)
            if len(oid) >= len(root_tuple) and oid[: len(root_tuple)] == root_tuple
        ]

    def get_tree(
        self,
        root_oid: str | Sequence[int] = "1.3.6.1",
        max_depth: int | None = None,
    ) -> dict[str, Any]:
        """สร้างโครงสร้างต้นไม้แบบซ้อนชั้นจาก root_oid"""
        root_node = self.get_node(root_oid, exact=True)
        if root_node is None:
            return {}

        def _build(node: MibNode, depth: int) -> dict[str, Any]:
            data = node.to_dict()
            if max_depth is not None and depth >= max_depth:
                data["children"] = []
                return data
            data["children"] = [
                _build(child, depth + 1) for child in self.get_children(node.oid)
            ]
            return data

        return _build(root_node, 0)

    def is_oid_in_module(
        self, oid: str | Sequence[int], module_name: str
    ) -> bool:
        """ตรวจสอบว่า OID อยู่ภายใต้โมดูล MIB ที่ระบุหรือไม่"""
        mod = self.get_module(module_name)
        if mod is None:
            return False
        parsed = parse_oid(oid)
        for root_str in mod.root_oids:
            if is_oid_prefix(root_str, parsed):
                return True
        for root_str in mod.related_root_oids:
            if is_oid_prefix(root_str, parsed):
                return True
        exact_node = self._nodes.get(parsed)
        if exact_node is not None and exact_node.module == mod.name:
            return True
        node, suffix = self.resolve_oid(parsed)
        if node is not None and node.module == mod.name:
            if mod.name == "RFC1213-MIB" and node.oid_str in (
                "1.3",
                "1.3.6",
                "1.3.6.1",
                "1.3.6.1.2",
                "1.3.6.1.2.1",
                "1.3.6.1.4",
                "1.3.6.1.4.1",
            ):
                return suffix == ()
            return True
        return False

    def infer_modules_for_oids(
        self, oids: Sequence[str | Sequence[int]]
    ) -> list[str]:
        """อนุมานชื่อโมดูล MIB จากชุด OID ที่ได้รับ"""
        found: set[str] = set()
        for raw_oid in oids:
            try:
                node, _ = self.resolve_oid(raw_oid, strict=True)
            except SnmpCodecError:
                continue
            if node is not None:
                found.add(node.module)
        return sorted(found)

    def search(
        self,
        query: str = "",
        *,
        mib_name: str = "",
        syntax: str = "",
        access: str = "",
        limit: int = 500,
    ) -> list[MibNode]:
        """ค้นหาโหนด MIB ด้วยชื่อ OID คำอธิบาย ชนิดข้อมูล หรือสิทธิ์เข้าถึง"""
        mod_filter = mib_name.strip()
        if mod_filter:
            mod = self.get_module(mod_filter)
            if mod is None:
                return []
            pool = self.list_module_nodes(mod.name, include_related=True)
        else:
            pool = [self._nodes[oid] for oid in sorted(self._nodes)]

        if syntax.strip():
            syn_lower = syntax.strip().lower()
            pool = [n for n in pool if n.syntax.lower() == syn_lower]
        if access.strip():
            acc_lower = access.strip().lower()
            pool = [n for n in pool if n.access.lower() == acc_lower]

        q = query.strip()
        eff_limit = max(0, int(limit))
        if not q:
            return pool[:eff_limit]

        q_lower = q.lower()
        stripped_oid = q.lstrip(".")
        if stripped_oid and all(seg.isdigit() for seg in stripped_oid.split(".")):
            try:
                q_tuple = parse_oid(q)
            except SnmpCodecError:
                q_tuple = ()
            if q_tuple:
                exact_matches = [n for n in pool if n.oid == q_tuple]
                subtree_matches = [
                    n
                    for n in pool
                    if n.oid != q_tuple
                    and len(n.oid) >= len(q_tuple)
                    and n.oid[: len(q_tuple)] == q_tuple
                ]
                if exact_matches or subtree_matches:
                    return (exact_matches + subtree_matches)[:eff_limit]
                lp_node, _ = self.resolve_oid(q_tuple)
                if lp_node is not None and (not mod_filter or lp_node in pool):
                    return [lp_node][:eff_limit]
                return []

        exact_name: list[MibNode] = []
        prefix_name: list[MibNode] = []
        substr_name: list[MibNode] = []
        other_match: list[MibNode] = []
        for node in pool:
            n_low = node.name.lower()
            qn_low = node.qualified_name.lower()
            if n_low == q_lower or qn_low == q_lower:
                exact_name.append(node)
            elif n_low.startswith(q_lower) or qn_low.startswith(q_lower):
                prefix_name.append(node)
            elif q_lower in n_low or q_lower in qn_low or q_lower in node.oid_str:
                substr_name.append(node)
            elif q_lower in node.description.lower() or q_lower in node.module.lower():
                other_match.append(node)
        ranked = exact_name + prefix_name + substr_name + other_match
        return ranked[:eff_limit]


_DEFAULT_MIB_DB: MibDatabase | None = None


def get_default_mib_database() -> MibDatabase:
    """คืนค่าอินสแตนซ์เริ่มต้นของ MibDatabase (singleton)"""
    global _DEFAULT_MIB_DB
    if _DEFAULT_MIB_DB is None:
        _DEFAULT_MIB_DB = MibDatabase()
    return _DEFAULT_MIB_DB


def lookup_mib_node(oid_or_name: str | Sequence[int]) -> MibNode | None:
    """ค้นหาโหนด MIB แบบยืดหยุ่นจากฐานข้อมูลเริ่มต้น"""
    return get_default_mib_database().get_node(oid_or_name, exact=False)


def resolve_oid_name(oid: str | Sequence[int], *, qualified: bool = True) -> str:
    """แปลง OID เป็นชื่อ MIB"""
    return get_default_mib_database().oid_to_name(oid, qualified=qualified)


def resolve_name_to_oid(name: str, module: str | None = None) -> str | None:
    """แปลงชื่อ MIB เป็น OID สตริง"""
    return get_default_mib_database().name_to_oid(name, module=module)


def search_mibs(query: str = "", *, mib_name: str = "") -> list[MibNode]:
    """ค้นหารายการ MIB จากคำค้นในฐานข้อมูลเริ่มต้น"""
    return get_default_mib_database().search(query, mib_name=mib_name)


def get_mib_stats() -> dict[str, Any]:
    """คืนสถิติฐานข้อมูล MIB แบบออฟไลน์และวันที่อัปเดตล่าสุด"""
    db = get_default_mib_database()
    mods = db.list_modules()
    return {
        "mib_db_updated": MIB_DB_UPDATED,
        "module_count": len(mods),
        "node_count": len(db._nodes),
        "enterprises": sorted({m.enterprise for m in mods}),
    }
