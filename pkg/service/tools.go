package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/engine"
	"github.com/theairblow/turnable/pkg/probe"
	pb "github.com/theairblow/turnable/pkg/service/proto"
)

// Limits of the probe tool
const (
	probeMaxParallel = 256              // most connections one probe makes at once
	probeMaxTimeout  = 60               // longest timeout of one probe request, in seconds
	probeMaxURLs     = 4096             // most URLs one probe may check
	probeMaxTotal    = 15 * time.Minute // longest a probe may run
)

// generateClientConfig builds a client config for a user out of the server instances the service runs
func (s *Server) generateClientConfig(req *pb.GenerateClientConfigRequest) (string, error) {
	userUUID := strings.TrimSpace(req.UserUuid)
	if _, err := uuid.Parse(userUUID); err != nil {
		return "", fmt.Errorf("invalid user uuid: %s", req.UserUuid)
	}

	servers := config.ServersConfig{Servers: map[string]config.ServerConfig{}}
	provs := map[string]providers.Provider{}

	s.mu.RLock()
	for _, inst := range s.instances {
		if inst.server == nil || len(req.ServerIds) > 0 && !slices.Contains(req.ServerIds, inst.serverID) {
			continue
		}

		cfg, err := config.ParseServerConfig([]byte(inst.rawConfig()))
		if err != nil {
			continue
		}

		if _, dup := servers.Servers[inst.serverID]; dup {
			s.mu.RUnlock()
			return "", fmt.Errorf("server id %q is used by more than one instance", inst.serverID)
		}

		cfg.Provider = inst.ProviderUUID
		servers.Servers[inst.serverID] = *cfg
		provs[inst.ProviderUUID] = inst.provider
	}
	s.mu.RUnlock()

	if len(servers.Servers) == 0 {
		return "", errors.New("no server instance matches")
	}

	cfg, err := servers.GenerateClientConfig(provs, userUUID, req.RouteIds)
	if err != nil {
		return "", err
	}

	if req.Json {
		out, err := cfg.ToJSON(false)
		return string(out), err
	}
	return cfg.ToURL()
}

// calculateMTU breaks down the per-packet overhead of a client config, or of a TURN platform with no cloak
func calculateMTU(req *pb.CalculateMtuRequest) (*pb.CalculateMtuResponse, error) {
	base := int(req.BaseMtu)
	if base < 576 || base > 65535 {
		return nil, fmt.Errorf("invalid base MTU %d", base)
	}

	var reports []engine.MTUReport
	if strings.TrimSpace(req.Config) == "" {
		r, err := engine.ComputeMTU(config.TypeRelay, nil, "", base)
		if err != nil {
			return nil, err
		}
		reports = []engine.MTUReport{r}
	} else {
		cfg, err := config.ParseClientConfig([]byte(req.Config))
		if err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
		if err := cfg.Validate(); err != nil {
			return nil, fmt.Errorf("validate config: %w", err)
		}
		if reports, err = engine.ClientMTU(cfg, base); err != nil {
			return nil, err
		}
	}

	resp := &pb.CalculateMtuResponse{Datagram: int32(reports[0].Datagram)}
	for _, r := range reports {
		out := &pb.MtuReport{ServerId: r.ServerID, PlatformId: r.EntryID, LinkMtu: int32(r.LinkMTU), Datagram: int32(r.Datagram)}
		for _, l := range r.Layers {
			out.Layers = append(out.Layers, &pb.MtuLayer{Name: l.Name, Overhead: int32(l.Overhead)})
		}
		resp.Reports = append(resp.Reports, out)
		resp.Datagram = min(resp.Datagram, out.Datagram)
	}
	resp.WireguardMtu = resp.Datagram - engine.WireGuardOverhead
	return resp, nil
}

// probeServices checks which services listed in the request are reachable, reporting progress as URLs are checked
func probeServices(ctx context.Context, req *pb.ProbeRequest, progress func(*pb.ProbeProgress)) (string, error) {
	services, err := probe.Parse(strings.NewReader(req.Services))
	if err != nil {
		return "", fmt.Errorf("parse services: %w", err)
	}

	urls := 0
	for _, svc := range services {
		urls += len(svc.URLs)
	}
	if urls == 0 {
		return "", errors.New("no services found")
	}
	if urls > probeMaxURLs {
		return "", fmt.Errorf("too many URLs: %d, at most %d", urls, probeMaxURLs)
	}

	parallel, timeout := int(req.Parallel), int(req.TimeoutSeconds)
	if parallel == 0 {
		parallel = 64
	}
	if timeout == 0 {
		timeout = 5
	}
	if parallel < 0 || parallel > probeMaxParallel {
		return "", fmt.Errorf("parallel must be between 1 and %d", probeMaxParallel)
	}
	if timeout < 0 || timeout > probeMaxTimeout {
		return "", fmt.Errorf("timeout_seconds must be between 1 and %d", probeMaxTimeout)
	}

	ctx, cancel := context.WithTimeout(ctx, probeMaxTotal)
	defer cancel()

	prober := probe.New(time.Duration(timeout)*time.Second, parallel)
	progress(&pb.ProbeProgress{Total: int32(urls)})
	var checked atomic.Int32
	prober.Progress = func(done, total int) {
		checked.Store(int32(done))
		progress(&pb.ProbeProgress{Done: int32(done), Total: int32(total)})
	}
	if !req.Force {
		if err := prober.DetectWhitelists(ctx); err != nil {
			return "", err
		}
	}

	var mu sync.Mutex
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	prober.Run(ctx, services, parallel, func(r probe.ServiceResult) {
		mu.Lock()
		defer mu.Unlock()
		start := out.Len()
		_ = enc.Encode(r)
		progress(&pb.ProbeProgress{Done: checked.Load(), Total: int32(urls), Result: strings.TrimSuffix(out.String()[start:], "\n")})
	})

	if err := ctx.Err(); err != nil {
		return out.String(), fmt.Errorf("probe interrupted: %w", err)
	}
	return out.String(), nil
}

// cacheDNS warms up the DNS cache
func cacheDNS() error {
	return common.ResolveAll()
}
