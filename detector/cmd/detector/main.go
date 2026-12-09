package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/santidelacarrera/shadowapi_guard/detector/bola"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/config"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/enforce"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/normalize"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/pipeline"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/policy"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/server"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/spool"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/telemetry"
	"github.com/santidelacarrera/shadowapi_guard/detector/internal/transport"
)

// version is stamped at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() { os.Exit(run()) }

func run() int {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid configuration, refusing to start:\n%v\n", err)
		return 2
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel})).
		With("component", "agent", "agent_id", cfg.AgentID, "tenant_id", cfg.TenantID, "version", version)
	slog.SetDefault(log)

	det, err := buildDetector(log)
	if err != nil {
		log.Error("detector setup failed", "stream", "ops", "error", err.Error())
		return 2
	}
	metrics := telemetry.New()

	var pseudo *normalize.Pseudonymizer
	if len(cfg.Privacy.PseudonymKey) > 0 {
		if pseudo, err = normalize.NewPseudonymizer(cfg.Privacy.PseudonymKey, cfg.TenantID, cfg.Privacy.PseudonymKeyID); err != nil {
			log.Error("pseudonymisation setup failed", "stream", "ops", "error", err.Error())
			return 2
		}
	} else {
		log.Warn("AGENT_PSEUDONYM_KEY not set: principal and object references are disabled", "stream", "ops")
	}
	norm, err := normalize.New(normalize.Options{
		TenantID: cfg.TenantID, AgentID: cfg.AgentID, ServiceName: cfg.ServiceName, Environment: cfg.Environment,
		Direction: cfg.Direction, Mode: cfg.Mode, HeaderAllowlist: cfg.Privacy.HeaderAllowlist,
		CaptureBodies: cfg.Privacy.CaptureBodies, MaxBodyBytes: cfg.Privacy.MaxBodyBytes,
		MaxPathBytes: cfg.Intake.MaxPathBytes, ObjectRefs: cfg.Privacy.ObjectRefs, Pseudo: pseudo,
	})
	if err != nil {
		log.Error("normalizer setup failed", "stream", "ops", "error", err.Error())
		return 2
	}
	if cfg.Privacy.CaptureBodies {
		log.Warn("body capture is ENABLED: redacted body samples will be transmitted", "stream", "ops")
	}
	if cfg.Transport.AllowInsecure {
		log.Warn("plain http transport explicitly allowed", "stream", "ops")
	}

	client, err := transport.NewHTTPClient(cfg.Transport, cfg.Pipeline.Workers)
	if err != nil {
		log.Error("transport setup failed", "stream", "ops", "error", err.Error())
		return 2
	}
	ua := "shadowapi-agent/" + version
	var sink transport.Sink
	if cfg.Transport.Kind == config.TransportV1 {
		sink = &transport.V1Sink{HTTP: client, BaseURL: cfg.Transport.URL, TenantID: cfg.TenantID, AgentID: cfg.AgentID,
			UserAgent: ua, Credential: cfg.Transport.Credential.Value}
	} else {
		sink = &transport.LegacySink{HTTP: client, BaseURL: cfg.Transport.URL, UserAgent: ua, Credential: cfg.Transport.Credential.Value}
	}
	var sp *spool.Spool
	if cfg.Spool.Dir != "" {
		if sp, err = spool.Open(cfg.Spool.Dir, cfg.Spool.MaxBytes, cfg.Spool.MaxAge, nil); err != nil {
			log.Error("spool setup failed", "stream", "ops", "error", err.Error())
			return 2
		}
		log.Info("disk spool enabled", "stream", "ops", "max_mb", cfg.Spool.MaxBytes>>20, "max_age", cfg.Spool.MaxAge.String())
	}
	pipe, err := pipeline.New(pipeline.Options{
		QueueSize: cfg.Pipeline.QueueSize, Workers: cfg.Pipeline.Workers, BatchMaxEvents: cfg.Pipeline.BatchMaxEvents,
		BatchMaxBytes: cfg.Pipeline.BatchMaxBytes, FlushInterval: cfg.Pipeline.FlushInterval,
		MaxAttempts: cfg.Transport.MaxAttempts, BackoffBase: cfg.Transport.BackoffBase, BackoffMax: cfg.Transport.BackoffMax,
		Sink: sink, Metrics: metrics, Log: log, Spool: sp, ReplayInterval: cfg.Spool.ReplayInterval,
	})
	if err != nil {
		log.Error("pipeline setup failed", "stream", "ops", "error", err.Error())
		return 2
	}
	hardStop, cancelHard := context.WithCancel(context.Background())
	defer cancelHard()
	pipe.Start(hardStop)

	srv := &server.Server{Detector: det, Normalizer: norm, Pipeline: pipe, Metrics: metrics, Log: log,
		Token: cfg.IntakeToken, Limits: cfg.Intake, Pseudo: pseudo}
	var policyDone chan struct{}
	stopPolicy := func() {}
	if cfg.Policy.Enabled {
		store, err := policy.NewStore(policy.Options{TenantID: cfg.TenantID, AgentID: cfg.AgentID,
			Key: []byte(cfg.Policy.Key.Value()), Enforcement: cfg.Policy.Enforcement})
		if err != nil {
			log.Error("policy setup failed", "stream", "ops", "error", err.Error())
			return 2
		}
		srv.Policy = store
		metrics.BindPolicies(store.Count)
		syncer := &policy.Syncer{HTTP: client, BaseURL: cfg.Transport.URL, UserAgent: ua, Credential: cfg.Transport.Credential.Value,
			Store: store, Interval: cfg.Policy.Interval, Metrics: metrics, Log: log}
		pctx, cancelPolicy := context.WithCancel(context.Background())
		policyDone = make(chan struct{})
		go func() { defer close(policyDone); syncer.Run(pctx) }()
		stopPolicy = cancelPolicy
		if cfg.Policy.Enforcement {
			log.Warn("enforcement declared: /decide answers with enforced=true for enforce-mode policies; an inline component must act on them", "stream", "ops")
		} else {
			log.Info("policies are advisory: this agent is passive and reports enforced=false", "stream", "ops")
		}
	}
	hs := &http.Server{
		Addr: cfg.ListenAddr, Handler: srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10,
	}

	// Inline enforcement point (opt-in): a reverse proxy in front of the protected service.
	var proxySrv *http.Server
	var proxyErr chan error
	if cfg.Proxy.Listen != "" {
		if srv.Policy == nil {
			log.Warn("proxy without policies: traffic is forwarded and observed, nothing can be enforced", "stream", "ops")
		}
		store := srv.Policy
		if store == nil { // an empty store keeps the proxy code path uniform
			store, err = policy.NewStore(policy.Options{TenantID: cfg.TenantID, AgentID: cfg.AgentID, Key: make([]byte, 32)})
			if err != nil {
				log.Error("proxy setup failed", "stream", "ops", "error", err.Error())
				return 2
			}
		}
		upstream, _ := url.Parse(cfg.Proxy.Upstream) // validated by config.Load
		px, err := enforce.New(enforce.Options{Upstream: upstream, Store: store, Pseudo: pseudo, Subject: det.Subject, Metrics: metrics, Log: log,
			MaxBodyBytes: cfg.Proxy.MaxBodyBytes, CaptureBodies: cfg.Privacy.CaptureBodies,
			Observe: func(o enforce.Observation) {
				srv.Handle(server.InEvent{Method: o.Method, Path: o.Path, Host: o.Host, Status: o.Status, RespBody: o.RespBody,
					Authorization: o.Authorization, Source: "agent-proxy", ContentType: o.ContentType, DurationMS: o.DurationMS, RequestID: o.RequestID})
			}})
		if err != nil {
			log.Error("proxy setup failed", "stream", "ops", "error", err.Error())
			return 2
		}
		pln, err := net.Listen("tcp", cfg.Proxy.Listen)
		if err != nil {
			log.Error("cannot listen (proxy)", "stream", "ops", "addr", cfg.Proxy.Listen, "error", err.Error())
			return 1
		}
		proxySrv = &http.Server{Handler: px, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10}
		proxyErr = make(chan error, 1)
		go func() { proxyErr <- proxySrv.Serve(pln) }()
		log.Info("inline proxy listening", "stream", "ops", "listen", cfg.Proxy.Listen, "enforcing", cfg.Policy.Enforcement)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	learnerDone := startLearnerSaver(ctx, det)

	// Bind first, announce afterwards: "agent started" must mean the port is accepting connections.
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		log.Error("cannot listen", "stream", "ops", "addr", cfg.ListenAddr, "error", err.Error())
		pipe.Shutdown(time.Second)
		return 1
	}
	listenErr := make(chan error, 1)
	go func() { listenErr <- hs.Serve(ln) }()
	log.Info("agent started", "stream", "ops", "listen", cfg.ListenAddr, "transport", cfg.Transport.Kind,
		"mode", cfg.Mode, "queue", cfg.Pipeline.QueueSize, "workers", cfg.Pipeline.Workers)

	exit := 0
	select {
	case <-ctx.Done():
		log.Info("shutdown requested", "stream", "ops")
	case err := <-listenErr:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("listener failed", "stream", "ops", "error", err.Error())
			exit = 1
		}
	case err := <-proxyErr: // a nil channel (proxy disabled) never fires
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("proxy listener failed", "stream", "ops", "error", err.Error())
			exit = 1
		}
	}
	// Orderly shutdown: stop intake first, then drain the buffer, then persist state.
	shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = hs.Shutdown(shCtx)
	if proxySrv != nil {
		_ = proxySrv.Shutdown(shCtx)
	}
	cancel()
	stopPolicy()
	if policyDone != nil {
		<-policyDone
	}
	lost := pipe.Shutdown(cfg.Pipeline.ShutdownTimeout)
	stop()
	<-learnerDone
	log.Info("agent stopped", "stream", "ops", "undelivered_events", lost,
		"sent_total", metrics.Sent.Value(), "dropped_total", metrics.Dropped.Total(), "uptime", metrics.Uptime().Round(time.Second).String())
	return exit
}

func buildDetector(log *slog.Logger) (*bola.Detector, error) {
	rules, err := loadRules()
	if err != nil {
		return nil, err
	}
	d := bola.New(rules)
	if secret, jwks := os.Getenv("JWT_HS256_SECRET"), os.Getenv("JWKS_URL"); secret != "" || jwks != "" {
		d.Verifier = &bola.Verifier{HS256Secret: []byte(secret), JWKSURL: jwks}
		log.Info("JWT signature verification enabled", "stream", "ops")
	} else {
		log.Warn("JWT signatures are NOT verified (set JWT_HS256_SECRET or JWKS_URL)", "stream", "ops")
	}
	if envOr("BOLA_LEARN", "1") == "1" {
		d.Learner = bola.NewLearner()
		if f := os.Getenv("LEARN_STATE_FILE"); f != "" {
			if err := d.Learner.Load(f); err != nil && !os.IsNotExist(err) {
				log.Warn("could not load learned rules", "stream", "ops", "error", err.Error())
			}
		}
	}
	return d, nil
}

func loadRules() ([]bola.Rule, error) {
	// default: /users/{id}... must belong to the token subject
	rules := []bola.Rule{
		{Template: "/users/{id}", Param: "id", Claim: "sub"},
		{Template: "/users/{id}/orders", Param: "id", Claim: "sub"},
		{Template: "/users/{id}/orders/{order}", Param: "id", Claim: "sub"},
	}
	if f := os.Getenv("BOLA_RULES_FILE"); f != "" {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read rules: %w", err)
		}
		if err := json.Unmarshal(raw, &rules); err != nil {
			return nil, fmt.Errorf("parse rules: %w", err)
		}
	}
	return rules, nil
}

// startLearnerSaver persists learned rules every minute and once more when ctx ends.
// The returned channel closes after the final save.
func startLearnerSaver(ctx context.Context, det *bola.Detector) <-chan struct{} {
	done := make(chan struct{})
	f := os.Getenv("LEARN_STATE_FILE")
	if f == "" || det.Learner == nil {
		close(done)
		return done
	}
	go func() {
		defer close(done)
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				_ = det.Learner.Save(f)
			case <-ctx.Done():
				_ = det.Learner.Save(f)
				return
			}
		}
	}()
	return done
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
