package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/theairblow/turnable/pkg/probe"
)

// ANSI color strings used by the probe report
const (
	probeReset  = "\x1b[0m"
	probeDim    = "\x1b[2m"
	probeBold   = "\x1b[1m"
	probeRed    = "\x1b[31m"
	probeGreen  = "\x1b[32m"
	probeYellow = "\x1b[33m"
	probeCyan   = "\x1b[36m"
)

// probeBarWidth is the width of the progress bar in cells
const probeBarWidth = 20

// probeOptions holds CLI flags for the probe subcommand
type probeOptions struct {
	force    bool   // skip the whitelist detection
	parallel int    // requests in flight
	timeout  int    // request timeout in seconds
	output   string // JSON lines results file
}

// newProbeCommand creates the probe cobra command
func newProbeCommand() *cobra.Command {
	opts := &probeOptions{}

	cmd := &cobra.Command{
		Use:   "probe <file>",
		Short: "Checks which services are reachable under whitelists",
		Long: "Checks which services are reachable under whitelists.\n\n" +
			"The file has one service per line: <name> <url1> [url2...]\n" +
			"Every IPv4 address of every URL host gets a GET request.\n" +
			"An entry like turn:IP[:port] (default port 3478) checks that a TURN server answers over UDP.\n" +
			"An entry like sfu:IP:port checks that an SFU media server answers STUN over UDP.\n" +
			"Anything after a # is ignored.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return probeMain(args[0], opts)
		},
	}

	cmd.Flags().BoolVarP(&opts.force, "force", "f", false, "skip checking whether we are under whitelists")
	cmd.Flags().IntVarP(&opts.parallel, "parallel", "p", 64, "how many connections to make in parallel")
	cmd.Flags().IntVarP(&opts.timeout, "timeout", "t", 5, "how long to wait until timing out, in seconds")
	cmd.Flags().StringVarP(&opts.output, "output", "o", "", "file to output results to")

	return cmd
}

// probeMain runs the probe command
func probeMain(path string, opts *probeOptions) error {
	if opts.parallel < 1 {
		return errors.New("--parallel must be at least 1")
	}
	if opts.timeout < 1 {
		return errors.New("--timeout must be at least 1 second")
	}

	services, err := probe.ParseFile(path)
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", path, err)
	}
	if len(services) == 0 {
		return fmt.Errorf("no services found in %s", path)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	prober := probe.New(time.Duration(opts.timeout)*time.Second, opts.parallel)
	if !opts.force {
		if err := detectWhitelists(ctx, prober); err != nil {
			return err
		}
	}

	var out *os.File
	if opts.output != "" {
		if out, err = os.Create(opts.output); err != nil {
			return fmt.Errorf("failed to create %s: %w", opts.output, err)
		}
		defer out.Close()
	}

	runProbe(ctx, prober, services, opts.parallel, newProbeReporter(services, out))
	return nil
}

// detectWhitelists fails unless only known whitelisted hosts are reachable
func detectWhitelists(ctx context.Context, prober *probe.Prober) error {
	slog.Info("checking whether we are under whitelists")
	check := prober.CheckWhitelist(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}

	switch {
	case probe.AnyUp(check.Other):
		return errors.New("not under whitelists: non-whitelisted hosts are reachable, use --force to probe anyway")
	case !probe.AnyUp(check.Whitelisted):
		return errors.New("no connectivity: whitelisted hosts are unreachable, use --force to probe anyway")
	}

	slog.Info("under whitelists, starting")
	return nil
}

// probeTask identifies one URL of one service
type probeTask struct {
	service int // index into the services slice
	url     int // index into the service's URLs
}

// probePending collects URL results until a whole service is done
type probePending struct {
	results   []probe.URLResult // results by URL index
	remaining int               // URLs not finished yet
}

// runProbe probes every URL with a worker pool and reports services as they complete
func runProbe(ctx context.Context, prober *probe.Prober, services []probe.Service, workers int, rep *probeReporter) {
	pending := make([]probePending, len(services))
	total := 0
	for i, svc := range services {
		pending[i] = probePending{results: make([]probe.URLResult, len(svc.URLs)), remaining: len(svc.URLs)}
		total += len(svc.URLs)
	}
	workers = min(workers, total)

	var mu sync.Mutex
	tasks := make(chan probeTask)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range tasks {
				res := prober.ProbeURL(ctx, services[t.service].URLs[t.url])
				if ctx.Err() != nil {
					continue
				}

				mu.Lock()
				p := &pending[t.service]
				p.results[t.url] = res
				p.remaining--
				done := p.remaining == 0
				mu.Unlock()

				if done {
					rep.add(probe.ServiceResult{
						Name:      services[t.service].Name,
						Reachable: probe.AnyUp(p.results),
						URLs:      p.results,
					})
				}
			}
		}()
	}

feed:
	for s, svc := range services {
		for u := range svc.URLs {
			select {
			case tasks <- probeTask{s, u}:
			case <-ctx.Done():
				break feed
			}
		}
	}
	close(tasks)
	wg.Wait()

	rep.finish(ctx.Err() != nil)
}

// probeReporter prints results and live progress, and appends results to the output file
type probeReporter struct {
	mu      sync.Mutex // serializes terminal and file writes
	tty     bool       // whether stdout is a terminal
	out     *os.File   // results file, may be nil
	total   int        // services to probe
	done    int        // services finished
	full    int        // services with every URL reachable
	partial int        // services with some URLs reachable
	failed  int        // services with no URL reachable
	start   time.Time  // when probing began
}

// newProbeReporter creates a reporter for the given services
func newProbeReporter(services []probe.Service, out *os.File) *probeReporter {
	info, err := os.Stdout.Stat()
	return &probeReporter{
		tty:   err == nil && info.Mode()&os.ModeCharDevice != 0,
		out:   out,
		total: len(services),
		start: time.Now(),
	}
}

// add prints one finished service, appends it to the output file and redraws the progress line
func (r *probeReporter) add(res probe.ServiceResult) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.done++
	switch up := res.Up(); {
	case up == len(res.URLs):
		r.full++
	case up > 0:
		r.partial++
	default:
		r.failed++
	}

	r.clearProgress()
	fmt.Print(formatService(res))
	r.drawProgress()

	if r.out != nil {
		if line, err := json.Marshal(res); err == nil {
			r.out.Write(append(line, '\n'))
		}
	}
}

// finish clears the progress line and prints the summary
func (r *probeReporter) finish(interrupted bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.clearProgress()
	if interrupted {
		fmt.Printf("%sinterrupted%s, ", probeYellow, probeReset)
	}
	fmt.Printf("%d/%d services in %s: %s%d up%s, %s%d partial%s, %s%d down%s\n",
		r.done, r.total, time.Since(r.start).Round(time.Millisecond),
		probeGreen, r.full, probeReset, probeYellow, r.partial, probeReset, probeRed, r.failed, probeReset)
}

// clearProgress erases the progress line
func (r *probeReporter) clearProgress() {
	if r.tty {
		fmt.Print("\r\x1b[K")
	}
}

// drawProgress renders the progress line without a trailing newline
func (r *probeReporter) drawProgress() {
	if !r.tty {
		return
	}

	filled := probeBarWidth * r.done / r.total
	elapsed := time.Since(r.start)
	eta := "--"
	if r.done > 0 && r.done < r.total {
		eta = (elapsed * time.Duration(r.total-r.done) / time.Duration(r.done)).Round(time.Second).String()
	}

	fmt.Printf("%s%s%s%s %d/%d %5.1f%%  %s✓%d%s %s◐%d%s %s✗%d%s  %.1f/s  ETA %s",
		probeCyan, strings.Repeat("█", filled), probeDim, strings.Repeat("░", probeBarWidth-filled)+probeReset,
		r.done, r.total, 100*float64(r.done)/float64(r.total),
		probeGreen, r.full, probeReset, probeYellow, r.partial, probeReset, probeRed, r.failed, probeReset,
		float64(r.done)/elapsed.Seconds(), eta)
}

// formatService renders a service result as a colored block
func formatService(res probe.ServiceResult) string {
	var b strings.Builder

	up := res.Up()
	mark, color := "✗", probeRed
	switch {
	case up == len(res.URLs):
		mark, color = "✓", probeGreen
	case up > 0:
		mark, color = "◐", probeYellow
	}
	fmt.Fprintf(&b, "%s%s%s %s%s%s %s(%d/%d)%s\n", color, mark, probeReset, probeBold, res.Name, probeReset, probeDim, up, len(res.URLs), probeReset)

	for _, u := range res.URLs {
		if !u.Reachable {
			reason := u.Error
			if reason == "" {
				reason = "unreachable"
			}
			fmt.Fprintf(&b, "  %s✗%s %s  %s%s%s", probeRed, probeReset, u.URL, probeRed, reason, probeReset)
		} else {
			fmt.Fprintf(&b, "  %s✓%s %s  %s%.0fms%s", probeGreen, probeReset, u.URL, probeCyan, u.PingMS, probeReset)
		}

		for _, ip := range u.IPs {
			if ip.Reachable {
				fmt.Fprintf(&b, "  %s%s %.0fms%s", probeDim, ip.IP, ip.PingMS, probeReset)
			} else {
				fmt.Fprintf(&b, "  %s%s %s%s", probeDim, ip.IP, ip.Error, probeReset)
			}
		}
		b.WriteByte('\n')
	}

	return b.String()
}
