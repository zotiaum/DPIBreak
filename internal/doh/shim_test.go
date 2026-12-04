package doh

import "github.com/miekg/dns"

// dnsMsg and the helpers below keep the test file readable.
type dnsMsg = dns.Msg

func fqdn(name string) string { return dns.Fqdn(name) }

func dnsTypeA() uint16 { return dns.TypeA }
