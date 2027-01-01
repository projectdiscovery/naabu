package fingerprint

import (
	"context"
	"crypto/tls"
	"errors"
	"hash/fnv"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
)

// DialFunc abstracts TCP dialing to support proxies.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Engine orchestrates concurrent service fingerprinting using nmap service probes.
type Engine struct {
	db             *ProbeDB
	workers        int
	timeout        time.Duration
	connectTimeout time.Duration // separate, shorter timeout for TCP dial (default 3s)
	fastMode       bool
	dialer         DialFunc
	intensityMax   int
	rpcPrograms    []RPCProgram // nmap-rpc programs tried on rpcbind matches; nil disables identification
	matchCache     sync.Map     // response hash → *matchCacheEntry (avoids re-matching identical banners)
}

// StreamResult is emitted by FingerprintStream for each completed target. Service is nil when no probe matched.
type StreamResult struct {
	IP      string
	Port    int
	Service *port.Service
}

type matchCacheEntry struct {
	result *MatchResult // nil = no match found
}

// New creates a fingerprint engine with parsed probes.
func New(db *ProbeDB, opts ...Option) *Engine {
	e := &Engine{
		db:             db,
		workers:        DefaultWorkers,
		timeout:        DefaultTimeout,
		connectTimeout: DefaultConnectTimeout,
		dialer:         defaultDialer,
		intensityMax:   7,
	}
	for _, o := range opts {
		o(e)
	}
	if e.connectTimeout > e.timeout {
		e.connectTimeout = e.timeout
	}
	return e
}

func defaultDialer(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

// Fingerprint runs probes against all targets and returns a map of "ip:port" -> Service.
func (e *Engine) Fingerprint(ctx context.Context, targets []Target) map[string]*port.Service {
	results := make(map[string]*port.Service)
	var mu sync.Mutex

	work := make(chan Target, len(targets))
	var wg sync.WaitGroup

	numWorkers := e.workers
	if numWorkers > len(targets) {
		numWorkers = len(targets)
	}

	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range work {
				if ctx.Err() != nil {
					return
				}
				r := e.fingerprintOne(ctx, t)
				if r != nil {
					key := net.JoinHostPort(t.IP, strconv.Itoa(t.Port))
					mu.Lock()
					results[key] = r.ToService()
					mu.Unlock()
				}
			}
		}()
	}

	for _, t := range targets {
		work <- t
	}
	close(work)
	wg.Wait()

	return results
}

// FingerprintStream processes targets from a channel and emits completed results,
// including targets without a service match. The caller can
// feed targets as ports are discovered during scanning, overlapping the scan
// and fingerprint phases to eliminate idle time between them.
func (e *Engine) FingerprintStream(ctx context.Context, targets <-chan Target) <-chan StreamResult {
	results := make(chan StreamResult, e.workers*2)

	var wg sync.WaitGroup
	for i := 0; i < e.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range targets {
				if ctx.Err() != nil {
					return
				}
				r := e.fingerprintOne(ctx, t)
				sr := StreamResult{IP: t.IP, Port: t.Port}
				if r != nil {
					sr.Service = r.ToService()
				}
				select {
				case results <- sr:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	return results
}

// fingerprintOne identifies the service on a single target. A probe match is
// final, except that the generic rpcbind label is narrowed to the RPC program
// the endpoint confirms.
func (e *Engine) fingerprintOne(ctx context.Context, t Target) *Result {
	r := e.matchProbes(ctx, t)
	if r != nil && r.Name == rpcServiceName && len(e.rpcPrograms) > 0 && ctx.Err() == nil {
		e.identifyRPCProgram(ctx, t, r)
	}
	return r
}

// matchProbes runs probes against a single target in two phases:
//
// Phase 1 (parallel): NULL probe and all port-hinted probes run simultaneously.
// The NULL probe passively listens for banners while active probes (GetRequest,
// etc.) send data. First hard match wins and cancels the other probes. This
// eliminates the sequential bottleneck where HTTP targets wait 6s for NULL
// to timeout before GetRequest even starts.
//
// Phase 2: non-hinted probes run in batches of four, sorted by rarity. A unique
// softmatched service narrows later batches; conflicting softmatches keep the
// full search. Skipped entirely in fast mode.
func (e *Engine) matchProbes(ctx context.Context, t Target) *Result {
	if e.db == nil || len(e.db.Probes) == 0 {
		return nil
	}
	if e.db.ExcludeTCP != nil && e.db.ExcludeTCP.Contains(t.Port) {
		return nil
	}

	addr := net.JoinHostPort(t.IP, strconv.Itoa(t.Port))

	isTLS := t.TLSDetected
	if !isTLS && !t.TLSChecked {
		isTLS = e.detectTLS(ctx, t)
	}

	hinted, fallback := e.classifyProbes(t.Port, isTLS)

	// Phase 1: run hinted probes in parallel
	type probeResult struct {
		hard *MatchResult
		soft *MatchResult
		tls  bool
	}

	var softResult *MatchResult
	var softTLS bool
	var conflictingSoftmatches bool
	rememberSoftmatch := func(soft *MatchResult, tls bool) {
		if soft == nil {
			return
		}
		if softResult == nil {
			softResult, softTLS = soft, tls
		} else if strings.TrimPrefix(softResult.Service, "ssl/") != strings.TrimPrefix(soft.Service, "ssl/") {
			conflictingSoftmatches = true
		}
	}
	var wrappedResult *MatchResult

	if len(hinted) > 0 {
		probeCtx, probeCancel := context.WithCancel(ctx)
		ch := make(chan probeResult, len(hinted))

		for _, sp := range hinted {
			sp := sp
			go func() {
				useTLS := isTLS
				if !useTLS && sp.SSLPorts != nil && sp.SSLPorts.Contains(t.Port) {
					useTLS = true
				}
				waitTimeout := sp.WaitDuration()
				if e.timeout > 0 && e.timeout < waitTimeout {
					waitTimeout = e.timeout
				}
				hard, soft := e.runProbe(probeCtx, sp, t, addr, useTLS, waitTimeout)
				ch <- probeResult{hard, soft, useTLS}
			}()
		}

		for i := 0; i < len(hinted); i++ {
			r := <-ch
			if r.hard != nil {
				if r.hard.Service == "tcpwrapped" {
					// Don't let tcpwrapped pre-empt real matches from
					// active hinted probes that may still be running.
					if wrappedResult == nil {
						wrappedResult = r.hard
					}
					continue
				}
				probeCancel()
				return matchResultToResult(r.hard, r.tls, "")
			}
			rememberSoftmatch(r.soft, r.tls)
		}
		probeCancel()
	}

	// Phase 2: run fallback probes in small batches to overlap TCP setup.
	// Instead of connecting sequentially (each waiting for its own handshake),
	// batches of probes dial concurrently so only one RTT is paid per batch.
	const fallbackBatchSize = 4
	var skipped []*ServiceProbe
	for i := 0; i < len(fallback) || (conflictingSoftmatches && len(skipped) > 0); {
		if ctx.Err() != nil {
			break
		}
		// A later conflict invalidates the earlier narrowing decision. Retry
		// only candidates that were skipped, never probes already sent.
		if conflictingSoftmatches && len(skipped) > 0 {
			fallback = append(skipped, fallback[i:]...)
			skipped = nil
			i = 0
		}
		batch := make([]*ServiceProbe, 0, fallbackBatchSize)
		for i < len(fallback) && len(batch) < fallbackBatchSize {
			sp := fallback[i]
			i++
			if softResult == nil || conflictingSoftmatches || e.probeSupportsService(sp, softResult.Service) {
				batch = append(batch, sp)
			} else {
				skipped = append(skipped, sp)
			}
		}
		if len(batch) == 0 {
			break
		}

		if len(batch) == 1 {
			sp := batch[0]
			useTLS := isTLS
			if !useTLS && sp.SSLPorts != nil && sp.SSLPorts.Contains(t.Port) {
				useTLS = true
			}
			waitTimeout := sp.WaitDuration()
			if e.timeout > 0 && e.timeout < waitTimeout {
				waitTimeout = e.timeout
			}
			result, soft := e.runProbe(ctx, sp, t, addr, useTLS, waitTimeout)
			if result != nil {
				return matchResultToResult(result, useTLS, "")
			}
			rememberSoftmatch(soft, useTLS)
			continue
		}

		batchCtx, batchCancel := context.WithCancel(ctx)
		batchCh := make(chan probeResult, len(batch))
		for _, sp := range batch {
			sp := sp
			go func() {
				useTLS := isTLS
				if !useTLS && sp.SSLPorts != nil && sp.SSLPorts.Contains(t.Port) {
					useTLS = true
				}
				waitTimeout := sp.WaitDuration()
				if e.timeout > 0 && e.timeout < waitTimeout {
					waitTimeout = e.timeout
				}
				hard, soft := e.runProbe(batchCtx, sp, t, addr, useTLS, waitTimeout)
				batchCh <- probeResult{hard, soft, useTLS}
			}()
		}
		for j := 0; j < len(batch); j++ {
			r := <-batchCh
			if r.hard != nil {
				batchCancel()
				return matchResultToResult(r.hard, r.tls, "")
			}
			rememberSoftmatch(r.soft, r.tls)
		}
		batchCancel()
	}

	if softResult != nil {
		return matchResultToResult(softResult, softTLS, "")
	}

	if wrappedResult != nil {
		return matchResultToResult(wrappedResult, false, "")
	}

	return nil
}

// probeSupportsService checks rules belonging to the probe and its explicit
// fallbacks. The implicit NULL fallback must not qualify every unrelated probe.
func (e *Engine) probeSupportsService(sp *ServiceProbe, service string) bool {
	service = strings.TrimPrefix(service, "ssl/")
	// A generic SSL softmatch identifies a tunnel, not the service behind it.
	if service == "ssl" {
		return true
	}
	supports := func(p *ServiceProbe) bool {
		for _, matches := range [][]*Match{p.Matches, p.SoftMatches} {
			for _, m := range matches {
				if strings.TrimPrefix(m.Service, "ssl/") == service {
					return true
				}
			}
		}
		return false
	}
	if supports(sp) {
		return true
	}
	for _, name := range strings.Split(sp.Fallback, ",") {
		if fb := e.findProbe(strings.TrimSpace(name)); fb != nil && supports(fb) {
			return true
		}
	}
	return false
}

// classifyProbes splits probes into hinted (run in parallel) and fallback
// (run sequentially) groups. Hinted probes are NULL + probes whose ports/sslports
// lists contain the target port.
func (e *Engine) classifyProbes(targetPort int, isTLS bool) (hinted, fallback []*ServiceProbe) {
	for _, sp := range e.db.Probes {
		if sp.Protocol != "TCP" {
			continue
		}
		if sp.Rarity > e.intensityMax {
			continue
		}

		isHinted := sp.Name == "NULL" ||
			(sp.Ports != nil && sp.Ports.Contains(targetPort)) ||
			(sp.SSLPorts != nil && sp.SSLPorts.Contains(targetPort))

		if isHinted {
			hinted = append(hinted, sp)
		} else if !e.fastMode {
			fallback = append(fallback, sp)
		}
	}

	sort.SliceStable(hinted, func(i, j int) bool {
		if hinted[i].Name == "NULL" {
			return true
		}
		if hinted[j].Name == "NULL" {
			return false
		}
		return hinted[i].Rarity < hinted[j].Rarity
	})

	sort.SliceStable(fallback, func(i, j int) bool {
		return fallback[i].Rarity < fallback[j].Rarity
	})

	return hinted, fallback
}

// connect opens the connection for one probe exchange. It is closed when ctx
// is cancelled (e.g. another parallel probe found a match) or the probe
// timeout expires, so blocking reads return immediately instead of waiting
// for their full timeout. The caller must call release.
func (e *Engine) connect(ctx context.Context, t Target, addr string, useTLS bool) (net.Conn, func(), error) {
	// Use a short connect timeout for the TCP dial, and a longer timeout for
	// the overall probe (TLS handshake + data exchange).
	dialCtx, dialCancel := context.WithTimeout(ctx, e.connectTimeout)
	conn, err := e.dialer(dialCtx, "tcp", addr)
	dialCancel()
	if err != nil {
		return nil, nil, err
	}

	probeCtx, probeCancel := context.WithTimeout(ctx, e.timeout)
	if useTLS {
		tlsConn := tls.Client(conn, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         t.Host,
		})
		if err := tlsConn.HandshakeContext(probeCtx); err != nil {
			probeCancel()
			conn.Close() //nolint:errcheck
			return nil, nil, err
		}
		conn = tlsConn
	}

	stop := context.AfterFunc(probeCtx, func() { _ = conn.Close() })
	release := func() {
		stop()
		probeCancel()
		conn.Close() //nolint:errcheck
	}
	return conn, release, nil
}

// runProbe sends a single probe and tries to match the response.
// Returns (hardMatch, softMatch).
func (e *Engine) runProbe(ctx context.Context, sp *ServiceProbe, t Target, addr string, useTLS bool, waitTimeout time.Duration) (*MatchResult, *MatchResult) {
	conn, release, err := e.connect(ctx, t, addr, useTLS)
	if err != nil {
		return nil, nil
	}
	defer release()

	if len(sp.Data) > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(e.timeout))
		if _, err := conn.Write(sp.Data); err != nil {
			return nil, nil
		}
	}

	allMatches := e.collectMatchSets(sp)

	readStart := time.Now()
	response, closedEarly := e.readResponseWithEarlyMatch(conn, waitTimeout, allMatches)

	if ctx.Err() != nil {
		return nil, nil
	}

	if len(response) == 0 {
		if closedEarly && sp.Name == "NULL" && sp.TCPWrappedMS > 0 {
			elapsed := time.Since(readStart)
			if elapsed < time.Duration(sp.TCPWrappedMS)*time.Millisecond {
				return &MatchResult{Service: "tcpwrapped"}, nil
			}
		}
		return nil, nil
	}

	return e.matchResponse(sp, allMatches, response)
}

// collectMatchSets gathers all match lists (probe + fallbacks) for early-match.
func (e *Engine) collectMatchSets(sp *ServiceProbe) [][]*Match {
	sets := [][]*Match{sp.Matches}
	for _, fbProbe := range e.matchFallbackProbes(sp) {
		sets = append(sets, fbProbe.Matches)
	}
	return sets
}

func (e *Engine) matchFallbackProbes(sp *ServiceProbe) []*ServiceProbe {
	var probes []*ServiceProbe
	seen := make(map[string]struct{})

	if sp.Fallback != "" {
		for _, fbName := range strings.Split(sp.Fallback, ",") {
			fbName = strings.TrimSpace(fbName)
			if fbName == "" {
				continue
			}
			if fbProbe := e.findProbe(fbName); fbProbe != nil {
				probes = append(probes, fbProbe)
				seen[strings.ToLower(fbProbe.Name)] = struct{}{}
			}
		}
	}

	// Nmap treats the tail of the NULL probe as a global fallback bucket:
	// responses from probes such as GenericLines can match softmatches stored
	// under NULL, including Golang net/http's generic 400 response.
	if sp.Name != "NULL" {
		if _, ok := seen["null"]; !ok {
			if nullProbe := e.findProbe("NULL"); nullProbe != nil {
				probes = append(probes, nullProbe)
			}
		}
	}

	return probes
}

// matchResponse tries all hard matches, then all soft matches including fallbacks.
func (e *Engine) matchResponse(sp *ServiceProbe, hardSets [][]*Match, response []byte) (*MatchResult, *MatchResult) {
	for _, matches := range hardSets {
		if result := e.tryMatches(matches, response); result != nil {
			return result.withBanner(response), nil
		}
	}

	if soft := e.tryMatches(sp.SoftMatches, response); soft != nil {
		return nil, soft.withBanner(response)
	}
	for _, fbProbe := range e.matchFallbackProbes(sp) {
		if soft := e.tryMatches(fbProbe.SoftMatches, response); soft != nil {
			return nil, soft.withBanner(response)
		}
	}

	return nil, nil
}

func (mr *MatchResult) withBanner(response []byte) *MatchResult {
	if mr == nil {
		return nil
	}
	cp := *mr
	cp.Banner = bytesToLatin1(response)
	return &cp
}

// maxProbeResponseBytes bounds how much of a single service banner is buffered
// and repeatedly scanned against probe regexes before stopping the read.
const maxProbeResponseBytes = 64 * 1024

// readResponseWithEarlyMatch accumulates data from the connection, trying
// pattern matching after each chunk. If any hard match succeeds, it returns
// immediately without the follow-up read delay — banner services (SSH, FTP,
// SMTP) are identified in <10ms instead of waiting for more data.
func (e *Engine) readResponseWithEarlyMatch(conn net.Conn, waitTimeout time.Duration, matchSets [][]*Match) (response []byte, closedEarly bool) {
	deadline := time.Now().Add(waitTimeout)
	buf := make([]byte, 65535)

	gotData := false
	for len(response) < maxProbeResponseBytes {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}

		readBuf := buf
		if left := maxProbeResponseBytes - len(response); left < len(readBuf) {
			readBuf = readBuf[:left]
		}
		_ = conn.SetReadDeadline(time.Now().Add(remaining))
		n, err := conn.Read(readBuf)
		if n > 0 {
			response = append(response, readBuf[:n]...)
			gotData = true

			for _, matches := range matchSets {
				if e.tryMatches(matches, response) != nil {
					return response, false
				}
			}
		}

		if err != nil {
			if isConnectionClosed(err) {
				if gotData {
					return response, false
				}
				return nil, true
			}
			break
		}
	}

	return response, false
}

func isConnectionClosed(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, net.ErrClosed) {
		return true
	}
	var netErr *net.OpError
	if errors.As(err, &netErr) {
		return !netErr.Timeout()
	}
	if os.IsTimeout(err) {
		return false
	}
	// EOF or connection reset = closed
	return true
}

// tryMatches runs response against a list of match directives.
// Three layers of optimization avoid running the regex engine unnecessarily:
//  1. Response cache: identical banners (by hash) return cached results instantly
//  2. Latin-1 conversion: done once and shared across all 3,997+ pattern checks
//  3. Literal prefix filter: patterns whose prefix doesn't appear in the response
//     are skipped without invoking the regex engine at all
func (e *Engine) tryMatches(matches []*Match, response []byte) *MatchResult {
	if len(matches) == 0 || len(response) == 0 {
		return nil
	}

	cacheKey := responseHash(matches, response)
	if cached, ok := e.matchCache.Load(cacheKey); ok {
		return cached.(*matchCacheEntry).result
	}

	latin1 := bytesToLatin1(response)
	var result *MatchResult

	for _, m := range matches {
		if !m.prefixMatches(latin1) {
			continue
		}
		match, err := m.Pattern.FindStringMatch(latin1)
		if err != nil || match == nil {
			continue
		}
		groups := match.Groups()
		strs := make([]string, len(groups))
		for i, g := range groups {
			strs[i] = g.String()
		}
		result = m.Apply(strs)
		break
	}

	e.matchCache.Store(cacheKey, &matchCacheEntry{result: result})
	return result
}

func responseHash(matches []*Match, response []byte) uint64 {
	h := fnv.New64a()
	var buf [8]byte
	for _, m := range matches {
		p := uintptr(unsafe.Pointer(m))
		buf[0] = byte(p)
		buf[1] = byte(p >> 8)
		buf[2] = byte(p >> 16)
		buf[3] = byte(p >> 24)
		buf[4] = byte(p >> 32)
		buf[5] = byte(p >> 40)
		buf[6] = byte(p >> 48)
		buf[7] = byte(p >> 56)
		_, _ = h.Write(buf[:])
	}
	_, _ = h.Write(response)
	return h.Sum64()
}

// detectTLS tries a TLS handshake on the target to determine if the port speaks TLS.
func (e *Engine) detectTLS(ctx context.Context, t Target) bool {
	if ctx.Err() != nil {
		return false
	}

	addr := net.JoinHostPort(t.IP, strconv.Itoa(t.Port))
	tlsTimeout := 2 * time.Second
	if e.timeout < tlsTimeout {
		tlsTimeout = e.timeout
	}

	dialCtx, cancel := context.WithTimeout(ctx, tlsTimeout)
	defer cancel()

	conn, err := e.dialer(dialCtx, "tcp", addr)
	if err != nil {
		return false
	}

	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         t.Host,
	})

	_ = conn.SetDeadline(time.Now().Add(tlsTimeout))
	err = tlsConn.Handshake()
	conn.Close() //nolint:errcheck

	return err == nil
}

// orderProbes selects and orders probes for a target port.
// Follows nmap's probe ordering:
//  1. NULL probe always first
//  2. Port-hinted probes (port in ports or sslports) sorted by rarity
//  3. Fallback probes (all others) sorted by rarity, only if not fast mode
func (e *Engine) orderProbes(targetPort int, isTLS bool) []*ServiceProbe {
	var hinted, fallback []*ServiceProbe

	for _, sp := range e.db.Probes {
		if sp.Protocol != "TCP" {
			continue
		}

		if sp.Rarity > e.intensityMax {
			continue
		}

		isHinted := false
		if sp.Ports != nil && sp.Ports.Contains(targetPort) {
			isHinted = true
		}
		if sp.SSLPorts != nil && sp.SSLPorts.Contains(targetPort) {
			isHinted = true
		}
		if sp.Name == "NULL" {
			isHinted = true
		}

		if isHinted {
			hinted = append(hinted, sp)
		} else if !e.fastMode {
			fallback = append(fallback, sp)
		}
	}

	sort.SliceStable(hinted, func(i, j int) bool {
		if hinted[i].Name == "NULL" {
			return true
		}
		if hinted[j].Name == "NULL" {
			return false
		}
		return hinted[i].Rarity < hinted[j].Rarity
	})

	sort.SliceStable(fallback, func(i, j int) bool {
		return fallback[i].Rarity < fallback[j].Rarity
	})

	return append(hinted, fallback...)
}

// FingerprintUDP runs UDP probes against targets.
func (e *Engine) FingerprintUDP(ctx context.Context, targets []Target) map[string]*port.Service {
	results := make(map[string]*port.Service)
	var mu sync.Mutex
	work := make(chan Target, len(targets))
	var wg sync.WaitGroup

	numWorkers := e.workers
	if numWorkers > len(targets) {
		numWorkers = len(targets)
	}

	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range work {
				if ctx.Err() != nil {
					return
				}
				r := e.fingerprintUDPOne(ctx, t)
				if r != nil {
					key := net.JoinHostPort(t.IP, strconv.Itoa(t.Port))
					mu.Lock()
					results[key] = r.ToService()
					mu.Unlock()
				}
			}
		}()
	}
	for _, t := range targets {
		work <- t
	}
	close(work)
	wg.Wait()
	return results
}

func (e *Engine) fingerprintUDPOne(ctx context.Context, t Target) *Result {
	if e.db != nil && e.db.ExcludeUDP != nil && e.db.ExcludeUDP.Contains(t.Port) {
		return nil
	}

	addr := net.JoinHostPort(t.IP, strconv.Itoa(t.Port))

	var softResult *MatchResult

	probes := e.orderUDPProbes(t.Port)
	for _, sp := range probes {
		if ctx.Err() != nil {
			return nil
		}
		conn, err := net.DialTimeout("udp", addr, e.timeout)
		if err != nil {
			continue
		}

		waitTimeout := sp.WaitDuration()
		if e.timeout > 0 && e.timeout < waitTimeout {
			waitTimeout = e.timeout
		}

		if len(sp.Data) > 0 {
			_ = conn.SetWriteDeadline(time.Now().Add(e.timeout))
			_, err = conn.Write(sp.Data)
			if err != nil {
				conn.Close() //nolint:errcheck
				continue
			}
		}

		_ = conn.SetReadDeadline(time.Now().Add(waitTimeout))
		buf := make([]byte, 65535)
		n, readErr := conn.Read(buf)
		conn.Close() //nolint:errcheck

		if n == 0 || readErr != nil {
			continue
		}

		allMatches := e.collectMatchSets(sp)
		hard, soft := e.matchResponse(sp, allMatches, buf[:n])
		if hard != nil {
			return matchResultToResult(hard, false, "")
		}
		if soft != nil && softResult == nil {
			softResult = soft
		}
	}

	if softResult != nil {
		return matchResultToResult(softResult, false, "")
	}
	return nil
}

func (e *Engine) orderUDPProbes(targetPort int) []*ServiceProbe {
	var hinted, fallback []*ServiceProbe
	for _, sp := range e.db.Probes {
		if sp.Protocol != "UDP" {
			continue
		}
		if sp.Rarity > e.intensityMax {
			continue
		}
		if sp.Ports != nil && sp.Ports.Contains(targetPort) {
			hinted = append(hinted, sp)
		} else if !e.fastMode {
			fallback = append(fallback, sp)
		}
	}
	sort.SliceStable(hinted, func(i, j int) bool {
		return hinted[i].Rarity < hinted[j].Rarity
	})
	sort.SliceStable(fallback, func(i, j int) bool {
		return fallback[i].Rarity < fallback[j].Rarity
	})
	return append(hinted, fallback...)
}

func (e *Engine) findProbe(name string) *ServiceProbe {
	for _, sp := range e.db.Probes {
		if strings.EqualFold(sp.Name, name) {
			return sp
		}
	}
	return nil
}

func matchResultToResult(mr *MatchResult, isTLS bool, banner string) *Result {
	if banner == "" {
		banner = mr.Banner
	}
	return &Result{
		Name:       mr.Service,
		Product:    mr.Product,
		Version:    mr.Version,
		ExtraInfo:  mr.Info,
		OSType:     mr.OS,
		DeviceType: mr.DeviceType,
		Banner:     banner,
		TLS:        isTLS,
		CPEs:       mr.CPEs,
	}
}
