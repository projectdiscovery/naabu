package runner

import (
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
)

// -sD reports the name a port number carries. The table is deliberately small:
// it lists ports whose name is stable and widely agreed, because a wrong name is
// worse than no name. A port that is not here keeps an empty service, and -sV
// still identifies whatever it can on top of this.
var tcpServiceNames = map[int]string{
	7: "echo", 9: "discard", 13: "daytime", 20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet",
	25: "smtp", 37: "time", 43: "whois", 53: "domain", 70: "gopher", 79: "finger", 80: "http",
	88: "kerberos", 109: "pop2", 110: "pop3", 111: "sunrpc", 113: "ident", 119: "nntp",
	123: "ntp", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 161: "snmp", 179: "bgp",
	194: "irc", 389: "ldap", 443: "https", 445: "microsoft-ds", 465: "smtps", 512: "exec",
	513: "login", 514: "shell", 515: "printer", 543: "klogin", 544: "kshell", 548: "afp",
	554: "rtsp", 587: "submission", 631: "ipp", 636: "ldaps", 646: "ldp", 873: "rsync",
	990: "ftps", 993: "imaps", 995: "pop3s", 1080: "socks", 1099: "rmi", 1433: "ms-sql-s",
	1521: "oracle", 1723: "pptp", 1883: "mqtt", 2049: "nfs", 2181: "zookeeper", 2375: "docker",
	2376: "docker-s", 2379: "etcd-client", 2380: "etcd-server", 3000: "grafana", 3128: "squid-http",
	3260: "iscsi", 3306: "mysql", 3389: "ms-wbt-server", 4369: "epmd", 4443: "https-alt",
	4505: "salt", 4506: "salt", 5000: "upnp", 5432: "postgresql", 5601: "kibana", 5672: "amqp",
	5900: "vnc", 5984: "couchdb", 6000: "x11", 6379: "redis", 6443: "kubernetes", 7001: "weblogic",
	7199: "cassandra", 8000: "http-alt", 8008: "http", 8009: "ajp13", 8080: "http-proxy",
	8081: "http", 8086: "influxdb", 8088: "http", 8090: "http", 8161: "activemq", 8443: "https-alt",
	8500: "consul", 8888: "http", 9000: "cslistener", 9001: "tor-orport", 9042: "cassandra",
	9090: "http", 9092: "kafka", 9093: "alertmanager", 9200: "elasticsearch", 9300: "elasticsearch",
	9418: "git", 9443: "https-alt", 10000: "webmin", 10250: "kubelet", 11211: "memcache",
	15672: "rabbitmq-management", 27017: "mongodb", 27018: "mongodb", 50000: "sap", 50070: "hdfs",
	61616: "activemq",
}

var udpServiceNames = map[int]string{
	53: "domain", 67: "dhcps", 68: "dhcpc", 69: "tftp", 111: "sunrpc", 123: "ntp",
	137: "netbios-ns", 138: "netbios-dgm", 161: "snmp", 162: "snmptrap", 500: "isakmp",
	514: "syslog", 520: "route", 623: "asf-rmcp", 1900: "ssdp", 4500: "ipsec-nat-t",
	5353: "mdns", 5355: "llmnr",
}

// serviceName returns the name a port carries for a protocol, or "" when the
// table does not know it.
func serviceName(p *port.Port) string {
	if p == nil {
		return ""
	}
	if p.Protocol == protocol.UDP {
		return udpServiceNames[p.Port]
	}
	return tcpServiceNames[p.Port]
}

// namePorts fills the service name of the scan's port list when -sD is set.
//
// It runs once, before any probe is sent, on purpose: the scanner hands the same
// *port.Port to every host it scans, so naming them while scans are in flight
// would be a write shared across goroutines. Naming them up front also means the
// stored result the nmap writers read carries the name, not just the live stream.
//
// A name -sV identifies wins, so the two flags compose: -sV says what is really
// listening, -sD says what the port number usually means.
func (r *Runner) namePorts(ports []*port.Port) {
	if !r.options.ServiceDiscovery {
		return
	}
	if r.templatePorts == nil {
		r.templatePorts = make(map[*port.Port]struct{}, len(ports))
	}
	for _, p := range ports {
		r.namePort(p)
		if p != nil {
			r.templatePorts[p] = struct{}{}
		}
	}
}

// nameResultPorts names the ports a result owns, which are the ones the scan did
// not take from the shared template list: a raw SYN or raw UDP response, a
// passive source, an explicit host:port target. The template ports are already
// named once in NewRunner and are skipped here, so nothing shared is written
// while scans are in flight.
func (r *Runner) nameResultPorts(ports []*port.Port) {
	if !r.options.ServiceDiscovery {
		return
	}
	for _, p := range ports {
		if p == nil {
			continue
		}
		if _, shared := r.templatePorts[p]; shared {
			continue
		}
		r.namePort(p)
	}
}

// namePort fills one port's name from the table, keeping an identified service.
func (r *Runner) namePort(p *port.Port) {
	if p == nil || (p.Service != nil && p.Service.Name != "") {
		return
	}
	name := serviceName(p)
	if name == "" {
		return
	}
	if p.Service == nil {
		p.Service = &port.Service{}
	}
	p.Service.Name = name
}

// nameStoredResults names every port already stored in scanResults before the
// final output reads it. Some scan paths store ports without a receive event,
// such as raw UDP responses, and verification replaces the result with copies.
func (r *Runner) nameStoredResults(scanResults *result.Result) {
	if !r.options.ServiceDiscovery || scanResults == nil {
		return
	}
	for hostResult := range scanResults.GetIPsPorts() {
		for _, p := range hostResult.Ports {
			before := ""
			if p.Service != nil {
				before = p.Service.Name
			}
			r.namePort(p)
			if p.Service != nil && p.Service.Name != before {
				scanResults.UpdatePortService(hostResult.IP, p)
			}
		}
	}
}
