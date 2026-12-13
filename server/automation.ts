import type { TrafficPacketInput } from './db.ts';

export interface ConfigTemplateDef {
  id: string;
  name: string;
  category: 'VLAN' | 'Interface' | 'Routing' | 'Security' | 'Firewall';
  description: string;
  fields: Array<{
    key: string;
    label: string;
    defaultValue: string;
    placeholder: string;
  }>;
  render: (params: Record<string, string>) => string;
}

export const CONFIG_TEMPLATES: ConfigTemplateDef[] = [
  {
    id: 'vlan_trunk',
    name: 'VLAN & Trunk Provisioning',
    category: 'VLAN',
    description: 'Creates enterprise VLAN segments and configures IEEE 802.1Q trunk interfaces with RSTP protection.',
    fields: [
      { key: 'vlan_id', label: 'VLAN ID', defaultValue: '30', placeholder: 'e.g. 30' },
      { key: 'vlan_name', label: 'VLAN Name', defaultValue: 'ENG_LAB', placeholder: 'e.g. ENG_LAB' },
      { key: 'interface_name', label: 'Uplink Interface', defaultValue: 'GigabitEthernet0/1', placeholder: 'e.g. Ethernet1' },
      { key: 'allowed_vlans', label: 'Allowed VLANs', defaultValue: '10,20,30,99', placeholder: '10,20,30,99' },
    ],
    render: (p) => [
      `! Ansible Template: VLAN & 802.1Q Trunk Provisioning`,
      `vlan ${p.vlan_id || '30'}`,
      ` name ${p.vlan_name || 'ENG_LAB'}`,
      `!`,
      `interface ${p.interface_name || 'GigabitEthernet0/1'}`,
      ` description Managed-802.1Q-Trunk`,
      ` switchport trunk encapsulation dot1q`,
      ` switchport mode trunk`,
      ` switchport trunk allowed vlan ${p.allowed_vlans || '10,20,30,99'}`,
      ` spanning-tree guard root`,
      ` no shutdown`,
      `end`,
    ].join('\n'),
  },
  {
    id: 'interface_ip',
    name: 'Interface & IPv4 Addressing',
    category: 'Interface',
    description: 'Configures Layer-3 routed interface addressing, MTU, and ICMP redirect hardening.',
    fields: [
      { key: 'interface_name', label: 'Interface Name', defaultValue: 'GigabitEthernet0/0/2', placeholder: 'GigabitEthernet0/0/2' },
      { key: 'description', label: 'Description', defaultValue: 'DMZ-Segment-Link', placeholder: 'Link description' },
      { key: 'ip_address', label: 'IPv4 Address', defaultValue: '10.10.30.1', placeholder: '10.10.30.1' },
      { key: 'subnet_mask', label: 'Subnet Mask', defaultValue: '255.255.255.0', placeholder: '255.255.255.0' },
    ],
    render: (p) => [
      `! Ansible Template: L3 Interface Configuration`,
      `interface ${p.interface_name || 'GigabitEthernet0/0/2'}`,
      ` description ${p.description || 'DMZ-Segment-Link'}`,
      ` ip address ${p.ip_address || '10.10.30.1'} ${p.subnet_mask || '255.255.255.0'}`,
      ` no ip redirects`,
      ` no ip unreachables`,
      ` no shutdown`,
      `end`,
    ].join('\n'),
  },
  {
    id: 'ospf_routing',
    name: 'OSPF Dynamic Routing',
    category: 'Routing',
    description: 'Configures single-area or multi-area OSPF with passive-interface security defaults.',
    fields: [
      { key: 'process_id', label: 'OSPF Process ID', defaultValue: '10', placeholder: '10' },
      { key: 'router_id', label: 'Router ID', defaultValue: '10.10.0.1', placeholder: '10.10.0.1' },
      { key: 'network_ip', label: 'Network Prefix', defaultValue: '10.10.30.0', placeholder: '10.10.30.0' },
      { key: 'wildcard_mask', label: 'Wildcard Mask', defaultValue: '0.0.0.255', placeholder: '0.0.0.255' },
      { key: 'area', label: 'OSPF Area', defaultValue: '0', placeholder: '0' },
    ],
    render: (p) => [
      `! Ansible Template: OSPF Routing Hardened`,
      `router ospf ${p.process_id || '10'}`,
      ` router-id ${p.router_id || '10.10.0.1'}`,
      ` passive-interface default`,
      ` no passive-interface GigabitEthernet0/0/0`,
      ` network ${p.network_ip || '10.10.30.0'} ${p.wildcard_mask || '0.0.0.255'} area ${p.area || '0'}`,
      `end`,
    ].join('\n'),
  },
  {
    id: 'ssh_hardening',
    name: 'SSHv2 & Management Hardening',
    category: 'Security',
    description: 'Enforces SSH version 2, disables Telnet and HTTP management, and restricts VTY access.',
    fields: [
      { key: 'domain_name', label: 'Domain Name', defaultValue: 'corp.netguard.local', placeholder: 'corp.netguard.local' },
      { key: 'mgmt_acl', label: 'Management Subnet', defaultValue: '10.10.99.0/24', placeholder: '10.10.99.0/24' },
      { key: 'timeout_sec', label: 'Exec Timeout (sec)', defaultValue: '300', placeholder: '300' },
    ],
    render: (p) => [
      `! Ansible Template: CIS Management Plane Hardening`,
      `ip domain-name ${p.domain_name || 'corp.netguard.local'}`,
      `ip ssh version 2`,
      `ip ssh time-out 60`,
      `ip ssh authentication-retries 3`,
      `no ip http server`,
      `ip http secure-server`,
      `access-list 99 permit ${p.mgmt_acl || '10.10.99.0/24'}`,
      `line vty 0 4`,
      ` access-class 99 in`,
      ` transport input ssh`,
      ` exec-timeout ${Math.max(1, Math.floor(Number(p.timeout_sec || 300) / 60))} 0`,
      ` login local`,
      `end`,
    ].join('\n'),
  },
  {
    id: 'perimeter_acl',
    name: 'Perimeter Firewall Baseline ACL',
    category: 'Firewall',
    description: 'Applies explicit HTTPS ingress allow and explicit default-deny termination policy.',
    fields: [
      { key: 'dmz_server', label: 'DMZ Target IP', defaultValue: '10.10.0.20', placeholder: '10.10.0.20' },
      { key: 'mgmt_subnet', label: 'Admin Subnet CIDR', defaultValue: '10.10.99.0/24', placeholder: '10.10.99.0/24' },
    ],
    render: (p) => [
      `! Ansible Template: Perimeter Firewall Baseline`,
      `policy-chain INBOUND`,
      ` permit tcp any host ${p.dmz_server || '10.10.0.20'} eq 443`,
      ` permit tcp ${p.mgmt_subnet || '10.10.99.0/24'} 10.10.0.0/24 eq 22`,
      ` deny ip any any log`,
      `end`,
    ].join('\n'),
  },
];

export interface ConfigValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
}

export function validateConfigurationText(configText: string): ConfigValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];
  const lines = configText.split('\n').map((l) => l.trim());

  if (!configText || lines.filter((l) => l.length > 0).length < 2) {
    errors.push('Configuration body must contain at least 2 valid configuration directives.');
  }

  const lower = configText.toLowerCase();
  if (lower.includes('transport input telnet') || /\btelnet\s+enable\b/.test(lower)) {
    errors.push('Security Policy Violation: Plaintext Telnet management is prohibited. Use SSHv2.');
  }
  if (/\bip\s+http\s+server\b/.test(lower) && !lower.includes('no ip http server')) {
    errors.push('Security Policy Violation: Unencrypted HTTP management server detected. Disable with "no ip http server".');
  }
  if (/snmp-server\s+community\s+(public|private)\b/i.test(configText)) {
    errors.push('Security Policy Violation: Default SNMP community string ("public" or "private") detected.');
  }
  if (lower.includes('permit ip any any') || lower.includes('allow any any')) {
    warnings.push('Broad wildcard rule ("permit ip any any") found—verify explicit least-privilege segmentation.');
  }
  if (lower.includes('password 0 ') || lower.includes('passwordauthentication yes')) {
    warnings.push('Cleartext or password-only authentication detected; prefer encrypted secrets or SSH keys.');
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

export function buildSimulatedAnsibleOutput(params: {
  hostname: string;
  ipAddress: string;
  vendor: string;
  templateName: string;
  oldHash: string;
  newHash: string;
}): string[] {
  const now = new Date().toISOString();
  return [
    `[${now}] ansible-playbook -i inventory/lab_hosts.ini playbooks/deploy_config.yml --limit ${params.hostname}`,
    `PLAY [Automated Network Configuration Deployment] *******************************`,
    `TASK [Gathering Device Facts via Netmiko/Paramiko (${params.vendor})] ***********`,
    `ok: [${params.hostname} (${params.ipAddress})] => {"ansible_net_vendor": "${params.vendor}", "mode": "simulated-ssh"}`,
    `TASK [Validate Candidate Configuration Policy] **********************************`,
    `ok: [${params.hostname}] => {"policy_check": "PASSED", "template": "${params.templateName}"}`,
    `TASK [Capture Pre-Change SHA-256 Backup] ****************************************`,
    `changed: [${params.hostname}] => {"backup_sha256": "${params.oldHash.slice(0, 16)}..."}`,
    `TASK [Apply Candidate Configuration Block] **************************************`,
    `changed: [${params.hostname}] => {"config_applied": true, "new_sha256": "${params.newHash.slice(0, 16)}..."}`,
    `TASK [Verify Running Configuration Integrity] ***********************************`,
    `ok: [${params.hostname}] => {"integrity": "VERIFIED"}`,
    `PLAY RECAP **********************************************************************`,
    `${params.hostname} : ok=5 changed=2 unreachable=0 failed=0 skipped=0`,
  ];
}

export interface DiscoveredHostCandidate {
  hostname: string;
  ip_address: string;
  mac_address: string;
  device_type: 'Router' | 'Switch' | 'Firewall' | 'Server';
  vendor: string;
  os_version: string;
  location: string;
  status: 'online' | 'offline' | 'degraded';
  config: string;
}

export function getSimulatedSubnetCandidates(subnetCidr: string): DiscoveredHostCandidate[] {
  const normalized = subnetCidr.trim();
  if (normalized === '192.168.50.0/24') {
    return [
      {
        hostname: 'branch-rtr-01',
        ip_address: '192.168.50.1',
        mac_address: '00:1B:44:71:2A:11',
        device_type: 'Router',
        vendor: 'Cisco IOS-XE',
        os_version: '17.6.4',
        location: 'Branch-West-IDF',
        status: 'online',
        config: 'hostname branch-rtr-01\nip ssh version 2\ninterface Gi0/0\n ip address 192.168.50.1 255.255.255.0\nline vty 0 4\n transport input ssh\nend',
      },
      {
        hostname: 'branch-sw-01',
        ip_address: '192.168.50.10',
        mac_address: '00:1B:44:71:2A:22',
        device_type: 'Switch',
        vendor: 'Aruba AOS-CX',
        os_version: '10.12',
        location: 'Branch-West-IDF',
        status: 'online',
        config: 'hostname branch-sw-01\nvlan 50\n name BRANCH_LAN\nspanning-tree mode rstp\nend',
      },
      {
        hostname: 'branch-iot-gw',
        ip_address: '192.168.50.45',
        mac_address: '00:1B:44:71:2A:99',
        device_type: 'Server',
        vendor: 'Alpine Linux',
        os_version: '3.19',
        location: 'Branch-West-Lab',
        status: 'offline',
        config: 'hostname branch-iot-gw\nsshd PermitRootLogin no\nend',
      },
    ];
  }

  if (normalized === '172.16.20.0/24') {
    return [
      {
        hostname: 'dmz-fw-02',
        ip_address: '172.16.20.2',
        mac_address: '00:1B:44:88:1B:02',
        device_type: 'Firewall',
        vendor: 'OPNsense',
        os_version: '24.7',
        location: 'DMZ-Zone-B',
        status: 'online',
        config: 'hostname dmz-fw-02\npolicy default-action deny log\nservice telnet disable\nend',
      },
      {
        hostname: 'dmz-web-01',
        ip_address: '172.16.20.15',
        mac_address: '00:1B:44:88:1B:15',
        device_type: 'Server',
        vendor: 'Ubuntu LTS',
        os_version: '24.04',
        location: 'DMZ-Zone-B',
        status: 'degraded',
        config: 'hostname dmz-web-01\nnginx tls 1.3\nufw default deny incoming\nend',
      },
    ];
  }

  // Default 10.10.0.0/24 campus core discovery
  return [
    {
      hostname: 'core-rtr-01',
      ip_address: '10.10.0.1',
      mac_address: '00:1B:44:11:3A:B7',
      device_type: 'Router',
      vendor: 'Cisco IOS-XE',
      os_version: '17.9.4a',
      location: 'DC-Rack-A1',
      status: 'online',
      config: 'hostname core-rtr-01\nip ssh version 2\nend',
    },
    {
      hostname: 'ngfw-edge-01',
      ip_address: '10.10.0.2',
      mac_address: '00:1B:44:22:8C:10',
      device_type: 'Firewall',
      vendor: 'pfSense / OPNsense',
      os_version: '24.7-CE',
      location: 'DC-Perimeter-A2',
      status: 'online',
      config: 'hostname ngfw-edge-01\npolicy default-action deny log\nend',
    },
    {
      hostname: 'edge-rtr-02',
      ip_address: '10.10.0.3',
      mac_address: '00:1B:44:11:3A:C9',
      device_type: 'Router',
      vendor: 'Juniper Junos',
      os_version: '23.4R1',
      location: 'DC-Rack-A2',
      status: 'online',
      config: 'set system host-name edge-rtr-02\nset system services ssh protocol-version v2\nset protocols bgp group WAN type external',
    },
    {
      hostname: 'core-sw-01',
      ip_address: '10.10.0.10',
      mac_address: '00:1B:44:33:9D:44',
      device_type: 'Switch',
      vendor: 'Arista EOS',
      os_version: '4.30.2F',
      location: 'DC-Rack-A3',
      status: 'online',
      config: 'hostname core-sw-01\nvlan 10\n name CORP_USERS\nend',
    },
    {
      hostname: 'dist-sw-02',
      ip_address: '10.10.0.11',
      mac_address: '00:1B:44:44:1F:82',
      device_type: 'Switch',
      vendor: 'Cisco Catalyst',
      os_version: '17.6.5',
      location: 'Floor-2-IDF',
      status: 'online',
      config: 'hostname dist-sw-02\nvlan 10\n name CORP_USERS\nend',
    },
    {
      hostname: 'srv-auth-01',
      ip_address: '10.10.0.20',
      mac_address: '00:1B:44:55:7A:C1',
      device_type: 'Server',
      vendor: 'Ubuntu LTS',
      os_version: '24.04',
      location: 'DC-Rack-B1',
      status: 'online',
      config: 'hostname srv-auth-01\nsshd PermitRootLogin no\nend',
    },
    {
      hostname: 'srv-log-02',
      ip_address: '10.10.0.21',
      mac_address: '00:1B:44:66:4E:09',
      device_type: 'Server',
      vendor: 'Debian Linux',
      os_version: '12.6',
      location: 'DC-Rack-B2',
      status: 'offline',
      config: 'hostname srv-log-02\nrsyslog listen tcp 6514 tls\nend',
    },
  ];
}

export function generateSimulatedTrafficScenario(
  scenario: 'normal' | 'port_scan' | 'syn_flood' | 'ssh_bruteforce' | 'c2_beacon'
): TrafficPacketInput[] {
  if (scenario === 'port_scan') {
    const ports = [21, 22, 23, 25, 80, 139, 443, 445, 3389];
    return ports.map((p, idx) => ({
      src_ip: '192.168.50.99',
      dst_ip: '10.10.0.20',
      src_port: 49000 + idx,
      dst_port: p,
      protocol: 'TCP',
      packet_size: 64,
      packet_count: 14,
      flags: 'SYN',
    }));
  }

  if (scenario === 'syn_flood') {
    return [
      {
        src_ip: '203.0.113.45',
        dst_ip: '10.10.0.2',
        src_port: 31200,
        dst_port: 443,
        protocol: 'TCP',
        packet_size: 60,
        packet_count: 1850,
        flags: 'SYN',
      },
      {
        src_ip: '198.51.100.77',
        dst_ip: '10.10.0.2',
        src_port: 44812,
        dst_port: 443,
        protocol: 'TCP',
        packet_size: 60,
        packet_count: 1420,
        flags: 'SYN',
      },
    ];
  }

  if (scenario === 'ssh_bruteforce') {
    return Array.from({ length: 6 }, (_, i) => ({
      src_ip: '172.16.20.91',
      dst_ip: '10.10.0.1',
      src_port: 52100 + i,
      dst_port: 22,
      protocol: 'SSH',
      packet_size: 128,
      packet_count: 35,
      flags: 'SYN,ACK',
    }));
  }

  if (scenario === 'c2_beacon') {
    return [
      {
        src_ip: '10.10.0.20',
        dst_ip: '198.51.100.200',
        src_port: 58321,
        dst_port: 4444,
        protocol: 'TCP',
        packet_size: 896,
        packet_count: 710,
        flags: 'PSH,ACK',
      },
      {
        src_ip: '10.10.0.11',
        dst_ip: '198.51.100.200',
        src_port: 59102,
        dst_port: 31337,
        protocol: 'TCP',
        packet_size: 512,
        packet_count: 190,
        flags: 'PSH,ACK',
      },
    ];
  }

  // Normal enterprise baseline
  return [
    { src_ip: '10.10.0.10', dst_ip: '10.10.0.20', src_port: 50120, dst_port: 443, protocol: 'HTTPS', packet_size: 1380, packet_count: 94, flags: 'ACK' },
    { src_ip: '10.10.0.11', dst_ip: '10.10.0.20', src_port: 53411, dst_port: 1812, protocol: 'UDP', packet_size: 210, packet_count: 31, flags: 'DATA' },
    { src_ip: '10.10.0.20', dst_ip: '10.10.0.1', src_port: 55100, dst_port: 123, protocol: 'UDP', packet_size: 90, packet_count: 10, flags: 'NTP' },
    { src_ip: '10.10.0.1', dst_ip: '10.10.0.10', src_port: 0, dst_port: 0, protocol: 'ICMP', packet_size: 64, packet_count: 8, flags: 'ECHO' },
  ];
}
