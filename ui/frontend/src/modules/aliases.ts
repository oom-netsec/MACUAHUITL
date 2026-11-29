// Términos técnicos que la paleta Ctrl+K encuentra aunque no estén en el nombre. Son datos, no claves i18n:
// los protocolos no se traducen. La clave es el id del módulo o «módulo/pestaña».
export const aliases: Record<string, string> = {
  transfer: "tftp ftp scp sftp http",
  terminal: "ssh telnet",
  visibility: "snmp netflow gnmi lldp cdp",
  "visibility/topo": "lldp cdp",
  "visibility/snmp": "snmp",
  "visibility/flows": "netflow",
  "visibility/gnmi": "gnmi",
  security: "radius tacacs ike ipsec pki",
  calc: "vlsm cidr wildcard",
  "calc/subnet": "cidr",
  vault: "credenciales secretos credentials secrets",
  review: "tac evidencia evidence mask secretos secrets",
};
