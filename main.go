// Command proxy-checker validates HTTP(S) and SOCKS proxies concurrently.
// It uses only the Go standard library.
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, code := parseFlags(args, stderr)
	if code >= 0 {
		return code
	}

	input := stdin
	if opts.inputPath != "-" {
		f, err := os.Open(opts.inputPath)
		if err != nil {
			errorf(stderr, "cannot open input: %v", err)
			return 1
		}
		defer f.Close()
		input = f
	}

	out := stdout
	var outFile *os.File
	if opts.outputPath != "" && opts.outputPath != "-" {
		f, err := os.Create(opts.outputPath)
		if err != nil {
			errorf(stderr, "cannot create output: %v", err)
			return 1
		}
		outFile, out = f, f
		defer outFile.Close()
	}

	start := time.Now()
	activeTargets := opts.targets
	var directIPs []string
	baselineHealthy := 0
	if opts.baseline {
		var healthy []*target
		healthy, directIPs = probeBaseline(ctx, opts.targets, opts.timeout, opts.insecure)
		baselineHealthy = len(healthy)
		if baselineHealthy > 0 {
			activeTargets = healthy
		}
	}
	if ctx.Err() != nil {
		return 130
	}

	var geo *geoClient
	var exitTargets []*target
	if opts.geo {
		var err error
		exitTargets, err = parseTargets(exitIPTargetSpec)
		if err != nil {
			errorf(stderr, "invalid exit IP targets: %v", err)
			return 1
		}
		geo = newGeoClient(geoEndpoint, min(geoLookupTimeout, opts.timeout), opts.insecure)
	}

	writer := newOutputWriter(opts.format, out)
	checkOpts := checkOptions{targets: activeTargets, insecure: opts.insecure, timeout: opts.timeout}
	results := make(chan Result, opts.concurrency*2)
	jobs := make(chan job, opts.concurrency*2)

	workCtx, cancelWork := context.WithCancel(ctx)
	defer cancelWork()
	producerDone := make(chan producerSummary, 1)
	go produce(workCtx, input, jobs, opts.dedupe, producerDone)

	var wg sync.WaitGroup
	for range opts.concurrency {
		wg.Go(func() {
			for j := range jobs {
				if j.err != "" {
					results <- Result{Line: j.line, Condition: cInvalid, Error: j.err}
					continue
				}
				r := checkProxy(workCtx, j.p, checkOpts)
				r.Line = j.line
				if r.Alive && geo != nil {
					enrichResult(workCtx, j.p, &r, exitTargets, checkOpts, geo)
				}
				results <- r
			}
		})
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	st := stats{conditions: make(map[string]int64)}
	var writeErr error
	var ticker *time.Ticker
	var tick <-chan time.Time
	if opts.progress {
		ticker = time.NewTicker(time.Second)
		defer ticker.Stop()
		tick = ticker.C
	}

	handle := func(r Result) {
		if writeErr != nil {
			return
		}
		if err := writer.write(r); err != nil {
			writeErr = err
			cancelWork()
			return
		}
		st.add(r)
	}

	if opts.progress {
	loop:
		for {
			select {
			case r, ok := <-results:
				if !ok {
					break loop
				}
				handle(r)
			case <-tick:
				fmt.Fprintf(stderr, "\rchecked=%d alive=%d dead=%d invalid=%d", st.checked, st.alive, st.dead, st.invalid)
			}
		}
		fmt.Fprintln(stderr)
	} else {
		for r := range results {
			handle(r)
		}
	}

	prod := <-producerDone
	if writeErr == nil {
		writeErr = writer.flush()
	}
	if writeErr != nil {
		errorf(stderr, "output error: %v", writeErr)
	}
	if prod.scanErr != nil {
		errorf(stderr, "input error: %v", prod.scanErr)
	}
	if outFile != nil {
		if err := outFile.Close(); err != nil && writeErr == nil {
			writeErr = err
			errorf(stderr, "output close error: %v", err)
		}
	}

	elapsed := time.Since(start)
	printSummary(stderr, &st, prod, elapsed, directIPs, opts.baseline, baselineHealthy > 0, ctx.Err() != nil, geo)

	if ctx.Err() != nil {
		return 130
	}
	if prod.scanErr != nil || writeErr != nil {
		return 1
	}
	return 0
}

type job struct {
	line int
	p    proxy
	err  string
}

type producerSummary struct {
	lines      int64
	duplicates int64
	scanErr    error
}

type stats struct {
	checked, alive, dead, invalid int64
	conditions                    map[string]int64
}

func (s *stats) add(r Result) {
	if r.Condition == cInvalid {
		s.invalid++
		return
	}
	s.checked++
	if r.Alive {
		s.alive++
	} else {
		s.dead++
	}
	s.conditions[r.Condition]++
}

func produce(ctx context.Context, r io.Reader, jobs chan<- job, dedupe bool, done chan<- producerSummary) {
	defer close(jobs)
	var sum producerSummary
	var seen map[proxyKey]struct{}
	if dedupe {
		seen = make(map[proxyKey]struct{})
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), maxInputLine)
	var lineNo int

	for sc.Scan() {
		lineNo++
		sum.lines++
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := parseProxyLine(line)
		if err != nil {
			if !sendJob(ctx, jobs, job{line: lineNo, err: err.Error()}) {
				done <- sum
				return
			}
			continue
		}
		if dedupe {
			k := proxyKey{p.scheme, p.user, p.pass, p.addr}
			if _, ok := seen[k]; ok {
				sum.duplicates++
				continue
			}
			seen[k] = struct{}{}
		}
		if !sendJob(ctx, jobs, job{line: lineNo, p: p}) {
			done <- sum
			return
		}
	}
	sum.scanErr = sc.Err()
	done <- sum
}

func sendJob(ctx context.Context, jobs chan<- job, j job) bool {
	select {
	case jobs <- j:
		return true
	case <-ctx.Done():
		return false
	}
}

func printSummary(w io.Writer, st *stats, prod producerSummary, elapsed time.Duration, directIPs []string, baseline, baselineHealthy, interrupted bool, geo *geoClient) {
	label := "Summary"
	if interrupted {
		label = "Summary (interrupted)"
	}
	fmt.Fprintf(w, "%s: checked=%d alive=%d dead=%d invalid=%d duplicates=%d input_lines=%d\n",
		label, st.checked, st.alive, st.dead, st.invalid, prod.duplicates, prod.lines)

	if len(st.conditions) > 0 {
		fmt.Fprint(w, "Conditions:")
		for _, c := range slices.Sorted(maps.Keys(st.conditions)) {
			fmt.Fprintf(w, " %s:%d", c, st.conditions[c])
		}
		fmt.Fprintln(w)
	}
	if geo != nil {
		unique, failed, cached := geo.stats()
		fmt.Fprintf(w, "Geo: unique=%d failed=%d cache_hits=%d\n", unique, failed, cached)
	}
	direct := "Direct egress: unavailable (all configured targets used)"
	switch {
	case !baseline:
		direct = "Direct egress: skipped (-baseline=false)"
	case len(directIPs) > 0:
		direct = "Direct egress: " + strings.Join(directIPs, ", ")
	case baselineHealthy:
		direct = "Direct egress: not reported by validation targets"
	}
	fmt.Fprintln(w, direct)
	rate := 0.0
	if elapsed > 0 {
		rate = float64(st.checked) / elapsed.Seconds()
	}
	fmt.Fprintf(w, "Elapsed: %s (%.1f proxies/s)\n", elapsed.Round(time.Millisecond), rate)
}
