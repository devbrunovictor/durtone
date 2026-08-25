package main

import "sync"

// pendingBlockedIPs buffers IPs this instance has just seen hit a honeypot, grouped by tenant,
// until the next heartbeat reports them to the control plane (routing.go's sendHeartbeat). The
// control plane persists them with a TTL and every fleet instance (including this one) picks the
// block back up on its next routing-table poll - see tenantRoute.blockedIPs in main.go and
// apps/api's recordBlockedIp/listActiveRoutes. There's no direct DB access from Go by design, so
// this "report up, receive back down" round trip through the two existing polling channels is the
// only way a block becomes fleet-wide.
type pendingBlockedIPs struct {
	mu       sync.Mutex
	byTenant map[string]map[string]struct{}
}

func newPendingBlockedIPs() *pendingBlockedIPs {
	return &pendingBlockedIPs{byTenant: make(map[string]map[string]struct{})}
}

func (pending *pendingBlockedIPs) report(tenantID, ip string) {
	if tenantID == "" || ip == "" {
		return
	}
	pending.mu.Lock()
	defer pending.mu.Unlock()
	ips, ok := pending.byTenant[tenantID]
	if !ok {
		ips = make(map[string]struct{})
		pending.byTenant[tenantID] = ips
	}
	ips[ip] = struct{}{}
}

// drain returns everything buffered since the last drain and resets the buffer - called once per
// heartbeat so a slow control plane doesn't cause duplicate/unbounded growth between cycles.
func (pending *pendingBlockedIPs) drain() map[string][]string {
	pending.mu.Lock()
	defer pending.mu.Unlock()
	if len(pending.byTenant) == 0 {
		return nil
	}
	result := make(map[string][]string, len(pending.byTenant))
	for tenantID, ips := range pending.byTenant {
		list := make([]string, 0, len(ips))
		for ip := range ips {
			list = append(list, ip)
		}
		result[tenantID] = list
	}
	pending.byTenant = make(map[string]map[string]struct{})
	return result
}
