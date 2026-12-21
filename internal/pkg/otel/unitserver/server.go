// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

// Package unitserver delivers the units of OTel components to their beat receivers
// over the Elastic Agent control protocol, so that changing a unit doesn't change
// the collector configuration. It is a workaround until the collector can deliver
// such configuration itself.
//
// The server is a cut-down version of the runtime manager's control protocol
// server (pkg/component/runtime), and must stay consistent with it as follows. A
// beat receiver reports its status through the collector, not over the control
// protocol, so the parts of the protocol that depend on status are different,
// and the parts that concern a process are left out. Changes to either server
// must keep to this, or update it. Where the two do the same, the unit server
// uses the runtime manager's code: its connection info, first check-in, chunked
// sending, check-in limits and stream error handling.
//
// The same as the runtime manager:
//   - Connections use mutual TLS, and a token identifies the component. Each
//     component gets its own token and client certificate, which its receiver
//     reads from the connection info in its config.
//   - The connection info has the format beat processes read on stdin, including
//     the agent info with the agent's mode, and allows chunking. The
//     agent.grpc settings for the message size and chunking apply.
//   - A stream that doesn't send its first check-in within 5s is closed. A
//     component can have only one check-in stream at a time.
//   - Every expected state lists all the expected units of the component. A
//     unit's config is left out when the receiver's last check-in shows it
//     applied the unit's config state index.
//   - A unit's config state index changes exactly when its config changes. A
//     log level change is sent without changing it.
//   - The expected state carries the agent info of the component model.
//   - A unit whose config has an error isn't delivered, and fails with the
//     error.
//
// Different, because receivers don't report status over the control protocol.
// Their check-ins carry the client's default unit states, which never change:
//   - Observed unit states are ignored. Check-ins only show that the receiver is
//     connected, and which configs it applied.
//   - A removed unit is left out of the expected state right away, instead of
//     being sent as stopped until the receiver confirms that it stopped. Config
//     state indexes come from one counter per component, so a unit that is
//     removed and added again never gets an index the receiver may still have.
//   - Nothing waits for the receiver to confirm the expected state, and nothing
//     is resent until it does.
//   - Missed check-ins and unit errors reach the component status through
//     ApplyStatus, which updates the states translated from the collector status,
//     and StatusChanged. Missed check-ins count as for beat processes, with the
//     check-in period in the component's spec: a component is degraded after
//     one, and fails with all its units after three. Failures the collector
//     status already reports are kept, as they're more specific. A check-in
//     clears the missed check-ins right away.
//
// Left out, because they concern a process:
//   - Features, component config and APM config. Receivers get the features
//     through their receiver config.
//   - Starting, restarting and killing the process. The server only restarts
//     itself, if it isn't listening.
//   - Actions and diagnostics, which go through collector extensions.
//   - A server name per process. The server certificate has a fixed name.
//
// Also unlike the runtime manager, the server doesn't close the stream of a
// removed component, as a stream is served by its component ID. If a component
// is removed and added again before the collector stops its old receiver, the
// old receiver may briefly get the units of the new component. The new
// component has new credentials, so its receiver config differs, and the
// collector replaces the old receiver.
package unitserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/gofrs/uuid/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	gproto "google.golang.org/protobuf/proto"

	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent-client/v7/pkg/client/chunk"
	"github.com/elastic/elastic-agent-client/v7/pkg/proto"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/internal/pkg/core/authority"
	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/component/runtime"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/ipc"
)

type unitKey struct {
	unitType client.UnitType
	id       string
}

// serverName is the name in the server certificate, which clients verify.
const serverName = "elastic-agent-otel-units"

// componentUnits holds the expected units of one component, and the
// credentials its receiver connects with.
type componentUnits struct {
	units map[unitKey]*proto.UnitExpected
	// changed is closed and replaced whenever the units change.
	changed chan struct{}
	// configStateIdx is the last config state index given to a unit. It only
	// grows, so a unit that is removed and added again gets a new index. The
	// receiver applies a config only when its index changes, and it can miss
	// the removal if the updates collapse or it reconnects in between.
	configStateIdx uint64

	// added is when the component was added, and lastCheckin when its receiver
	// last checked in, zero if it never did.
	added       time.Time
	lastCheckin time.Time
	// checkinPeriod is how often the receiver must check in.
	checkinPeriod time.Duration
	// missedCheckins is how many check-ins the receiver missed, as of the last
	// check-in period.
	missedCheckins int
	// connected is whether the receiver has a check-in stream open. As in the
	// runtime manager, it can have only one.
	connected bool
	// agentInfo is the agent info of the component, sent with its units.
	agentInfo *proto.AgentInfo

	token      string
	clientCert *authority.Pair
}

// Server is a control protocol server that only implements check-ins, and only
// to send expected units. A receiver's token identifies its component.
type Server struct {
	proto.UnimplementedElasticAgentServer

	logger         *logger.Logger
	address        string
	agentInfo      info.Agent
	maxMessageSize int

	// ca and serverCert are created on first use, as generating their keys is
	// slow, and most agents have no components to serve.
	// They're protected by mx.
	ca         *authority.CertificateAuthority
	serverCert *authority.Pair

	mx         sync.Mutex
	components map[string]*componentUnits
	// tokens maps receiver tokens to component IDs.
	tokens map[string]string
	// updated is closed and replaced on every Update, for receivers whose
	// component has no units yet.
	updated chan struct{}

	// checkinPeriodOverride, if set, is how often all receivers must check
	// in, instead of the period in their spec.
	checkinPeriodOverride time.Duration
	// initialCheckinTimeout is how long a new stream may take to send its
	// first check-in.
	initialCheckinTimeout time.Duration
	// serving is whether the server is listening, and startErr the error from
	// the last attempt to start listening.
	serving  bool
	startErr error
	// reportedStartErr is the start error as of the last check-in period, which
	// ApplyStatus reports.
	reportedStartErr error
	// statusChanged receives when ApplyStatus changes what it applies.
	statusChanged chan struct{}

	// checkinChunkingDisabled disables chunking the expected state, even for
	// receivers that support it.
	checkinChunkingDisabled bool

	// createListener creates the listener, replaced in tests.
	createListener func(log *logger.Logger, address string) (net.Listener, error)
}

// Option configures a Server.
type Option func(*Server)

// WithCheckinChunkingDisabled disables chunking the expected state, as the
// agent.grpc.checkin_chunking_disabled setting does for the runtime manager.
func WithCheckinChunkingDisabled(disabled bool) Option {
	return func(s *Server) {
		s.checkinChunkingDisabled = disabled
	}
}

// WithCheckinPeriod sets how often all receivers must check in, instead of the
// period in their spec. It's meant for tests.
func WithCheckinPeriod(period time.Duration) Option {
	return func(s *Server) {
		s.checkinPeriodOverride = period
	}
}

// New returns a server that listens on address, a unix:// or npipe:// URL.
func New(logger *logger.Logger, address string, agentInfo info.Agent, maxMessageSize int, opts ...Option) (*Server, error) {
	server := &Server{
		logger:         logger,
		address:        address,
		agentInfo:      agentInfo,
		maxMessageSize: maxMessageSize,
		components:     make(map[string]*componentUnits),
		tokens:         make(map[string]string),
		updated:        make(chan struct{}),
		statusChanged:  make(chan struct{}, 1),
		createListener: ipc.CreateListener,

		initialCheckinTimeout: runtime.InitialCheckinTimeout,
	}
	for _, opt := range opts {
		opt(server)
	}
	return server, nil
}

// Start listens on the server's address and serves the control protocol in the
// background until ctx is done. It returns once the server is listening, so
// receivers started after it can connect right away. If the server can't start
// listening, it logs the error, and tries again every check-in period. Its
// receivers miss check-ins until it succeeds, which ApplyStatus reports with
// the error.
func (s *Server) Start(ctx context.Context) {
	if err := s.serve(ctx); err != nil {
		s.logger.Errorf("Failed to start the unit server, will retry: %v", err)
	}
	go s.checkReceivers(ctx)
}

// serve starts listening, and serves in the background until ctx is done.
func (s *Server) serve(ctx context.Context) error {
	server, listener, err := s.listen()
	// Recorded before serving starts, as serving can stop right away.
	s.mx.Lock()
	s.serving = err == nil
	s.startErr = err
	s.mx.Unlock()
	if err != nil {
		return err
	}

	// The server stops when ctx is done. If it stops serving on its own, its
	// context is cancelled too, so the goroutine stopping it doesn't stay
	// behind when the server is started again.
	serveCtx, stopServing := context.WithCancel(ctx)
	go func() {
		<-serveCtx.Done()
		server.Stop()
	}()
	go func() {
		defer stopServing()
		err := server.Serve(listener)
		ipc.CleanupListener(s.logger, s.address)
		if err != nil && !errors.Is(err, grpc.ErrServerStopped) && ctx.Err() == nil {
			s.logger.Errorf("Unit server stopped serving at %s, will restart: %v", s.address, err)
			s.mx.Lock()
			s.serving = false
			s.startErr = err
			s.mx.Unlock()
		}
	}()
	s.logger.Infof("Serving units to OTel receivers at %s", s.address)
	return nil
}

// ensureAuthority creates the certificate authority and the server certificate
// if they don't exist yet. The caller must hold mx.
func (s *Server) ensureAuthority() error {
	if s.ca != nil {
		return nil
	}
	ca, err := authority.NewCA()
	if err != nil {
		return fmt.Errorf("failed to create certificate authority: %w", err)
	}
	serverCert, err := ca.GeneratePairWithName(serverName)
	if err != nil {
		return fmt.Errorf("failed to create server certificate: %w", err)
	}
	s.ca = ca
	s.serverCert = serverCert
	return nil
}

// listen creates the gRPC server and starts listening.
func (s *Server) listen() (*grpc.Server, net.Listener, error) {
	s.mx.Lock()
	err := s.ensureAuthority()
	ca, serverCert := s.ca, s.serverCert
	s.mx.Unlock()
	if err != nil {
		return nil, nil, err
	}

	certPool := x509.NewCertPool()
	if !certPool.AppendCertsFromPEM(ca.Crt()) {
		return nil, nil, errors.New("failed to add the certificate authority to the pool")
	}
	creds := credentials.NewTLS(&tls.Config{
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    certPool,
		Certificates: []tls.Certificate{*serverCert.Certificate},
		MinVersion:   tls.VersionTLS12,
	})
	server := grpc.NewServer(grpc.Creds(creds), grpc.MaxRecvMsgSize(s.maxMessageSize))
	proto.RegisterElasticAgentServer(server, s)

	listener, err := s.createListener(s.logger, s.address)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create listener for %s: %w", s.address, err)
	}
	return server, listener, nil
}

// Register creates the credentials of the components, so that the connection
// info for their receivers is available, without delivering any units. No
// component is removed.
func (s *Server) Register(components []component.Component) {
	s.mx.Lock()
	defer s.mx.Unlock()
	for _, comp := range components {
		s.register(comp)
	}
}

// register returns the state of a component, creating it with its credentials
// if it doesn't exist. It returns nil if the credentials can't be created.
func (s *Server) register(comp component.Component) *componentUnits {
	cu, ok := s.components[comp.ID]
	if !ok {
		var err error
		cu, err = s.newComponentUnits()
		if err != nil {
			s.logger.Errorf("failed to create control protocol credentials for %s: %v", comp.ID, err)
			return nil
		}
		s.components[comp.ID] = cu
		s.tokens[cu.token] = comp.ID
	}
	cu.checkinPeriod = s.checkinPeriod(comp)
	return cu
}

// checkinPeriod returns how often the receiver of a component must check in.
// As for beat processes, that's the check-in timeout in the component's spec.
func (s *Server) checkinPeriod(comp component.Component) time.Duration {
	if s.checkinPeriodOverride > 0 {
		return s.checkinPeriodOverride
	}
	if comp.InputSpec != nil && comp.InputSpec.Spec.Command != nil && comp.InputSpec.Spec.Command.Timeouts.Checkin > 0 {
		return comp.InputSpec.Spec.Command.Timeouts.Checkin
	}
	return defaultCheckinPeriod
}

// Update sets the expected units of the components, registering the ones that
// aren't yet. Components missing from the list are removed, with all their
// units.
func (s *Server) Update(components []component.Component) {
	s.mx.Lock()
	defer s.mx.Unlock()

	seen := make(map[string]bool)
	for _, comp := range components {
		seen[comp.ID] = true
		cu := s.register(comp)
		if cu == nil {
			continue
		}
		changed := cu.update(comp.Units)
		if !gproto.Equal(cu.agentInfo, comp.AgentInfo) {
			cu.agentInfo = comp.AgentInfo
			changed = true
		}
		if changed {
			close(cu.changed)
			cu.changed = make(chan struct{})
		}
	}
	for id, cu := range s.components {
		if !seen[id] {
			delete(s.components, id)
			delete(s.tokens, cu.token)
			close(cu.changed)
		}
	}
	close(s.updated)
	s.updated = make(chan struct{})
}

// newComponentUnits creates the state for a new component, with credentials
// that stay the same for as long as the component exists, so its receiver
// config doesn't change. The caller must hold mx.
func (s *Server) newComponentUnits() (*componentUnits, error) {
	if err := s.ensureAuthority(); err != nil {
		return nil, err
	}
	token, err := uuid.NewV4()
	if err != nil {
		return nil, err
	}
	clientCert, err := s.ca.GeneratePair()
	if err != nil {
		return nil, err
	}
	return &componentUnits{
		units:      make(map[unitKey]*proto.UnitExpected),
		changed:    make(chan struct{}),
		added:      time.Now(),
		token:      token.String(),
		clientCert: clientCert,
	}, nil
}

// checkedIn records a check-in from the receiver of a component. If the
// receiver had missed check-ins, its status recovers right away, as it does for
// a beat process that starts again, instead of in the next check-in period.
func (s *Server) checkedIn(componentID string) {
	s.mx.Lock()
	recovered := false
	if cu, ok := s.components[componentID]; ok {
		cu.lastCheckin = time.Now()
		recovered = cu.missedCheckins > 0
		cu.missedCheckins = 0
	}
	s.mx.Unlock()
	if recovered {
		s.notifyStatusChanged()
	}
}

// ConnectionInfo returns the connection info for a component's receiver, in the
// same format the runtime manager gives beat processes on stdin. It contains the
// receiver's private key and token, so it must be treated as a secret.
func (s *Server) ConnectionInfo(componentID string) ([]byte, error) {
	s.mx.Lock()
	defer s.mx.Unlock()
	cu, ok := s.components[componentID]
	if !ok {
		return nil, fmt.Errorf("unknown component %s", componentID)
	}
	services := []proto.ConnInfoServices{proto.ConnInfoServices_CheckinV2}
	// Deterministic, as the connection info is in the receiver config, which
	// mustn't change while the component exists.
	return gproto.MarshalOptions{Deterministic: true}.Marshal(runtime.NewStartUpInfo(s.address, serverName, cu.token, s.ca, cu.clientCert, services, s.maxMessageSize, s.agentInfo))
}

// update applies the component units and reports whether anything changed.
func (cu *componentUnits) update(units []component.Unit) bool {
	changed := false
	seen := make(map[unitKey]bool)
	for _, unit := range units {
		if unit.Err != nil || unit.Config == nil {
			continue
		}
		key := unitKey{unitType: unit.Type, id: unit.ID}
		seen[key] = true
		existing, ok := cu.units[key]
		switch {
		case !ok:
			cu.configStateIdx++
			cu.units[key] = &proto.UnitExpected{
				Id:             unit.ID,
				Type:           proto.UnitType(unit.Type),
				State:          proto.State_HEALTHY,
				ConfigStateIdx: cu.configStateIdx,
				Config:         unit.Config,
				LogLevel:       proto.UnitLogLevel(unit.LogLevel),
			}
			changed = true
		case !gproto.Equal(existing.Config, unit.Config):
			cu.configStateIdx++
			existing.Config = unit.Config
			existing.ConfigStateIdx = cu.configStateIdx
			existing.LogLevel = proto.UnitLogLevel(unit.LogLevel)
			changed = true
		case existing.LogLevel != proto.UnitLogLevel(unit.LogLevel):
			existing.LogLevel = proto.UnitLogLevel(unit.LogLevel)
			changed = true
		}
	}
	for key := range cu.units {
		if !seen[key] {
			delete(cu.units, key)
			changed = true
		}
	}
	return changed
}

// expected returns the expected state for a component and a channel that is
// closed when it changes.
func (s *Server) expected(componentID string) (*proto.CheckinExpected, <-chan struct{}) {
	s.mx.Lock()
	defer s.mx.Unlock()

	msg := &proto.CheckinExpected{}
	cu, ok := s.components[componentID]
	if !ok {
		// Unknown or removed component: send no units, and check again on the
		// next update.
		return msg, s.updated
	}
	// As the runtime manager does, send the agent info of the component model.
	msg.AgentInfo = cu.agentInfo
	msg.Units = make([]*proto.UnitExpected, 0, len(cu.units))
	for _, unit := range cu.units {
		// copy, as Update modifies the units in place; it replaces configs
		// rather than modifying them, so they can be shared
		msg.Units = append(msg.Units, copyUnit(unit))
	}
	return msg, cu.changed
}

func copyUnit(unit *proto.UnitExpected) *proto.UnitExpected {
	return &proto.UnitExpected{
		Id:             unit.Id,
		Type:           unit.Type,
		State:          unit.State,
		ConfigStateIdx: unit.ConfigStateIdx,
		Config:         unit.Config,
		LogLevel:       unit.LogLevel,
	}
}

// appliedConfigs returns the config state index of each unit the receiver
// reports having.
func appliedConfigs(observed *proto.CheckinObserved) map[unitKey]uint64 {
	applied := make(map[unitKey]uint64, len(observed.Units))
	for _, unit := range observed.Units {
		applied[unitKey{unitType: client.UnitType(unit.Type), id: unit.Id}] = unit.ConfigStateIdx
	}
	return applied
}

// withoutAppliedConfigs returns the expected state without the configs the
// receiver already has, as the runtime manager sends it to beat processes. The
// receiver keeps a unit's config while its config state index is the same.
func withoutAppliedConfigs(expected *proto.CheckinExpected, applied map[unitKey]uint64) *proto.CheckinExpected {
	msg := &proto.CheckinExpected{
		AgentInfo: expected.AgentInfo,
		Units:     make([]*proto.UnitExpected, 0, len(expected.Units)),
	}
	for _, unit := range expected.Units {
		unit = copyUnit(unit)
		if idx, ok := applied[unitKey{unitType: client.UnitType(unit.Type), id: unit.Id}]; ok && idx == unit.ConfigStateIdx {
			unit.Config = nil
		}
		msg.Units = append(msg.Units, unit)
	}
	return msg
}

// CheckinV2 sends the receiver its expected units whenever they change.
func (s *Server) CheckinV2(server proto.ElasticAgent_CheckinV2Server) error {
	first, err := runtime.ReceiveInitialCheckin(server, s.initialCheckinTimeout)
	if err != nil || first == nil {
		return err
	}
	s.mx.Lock()
	componentID, ok := s.tokens[first.Token]
	if !ok {
		s.mx.Unlock()
		return status.Error(codes.PermissionDenied, "invalid token")
	}
	cu := s.components[componentID]
	if cu.connected {
		s.mx.Unlock()
		s.logger.Debugf("check-in stream already connected for component %s; closing connection", componentID)
		return status.Error(codes.AlreadyExists, "component already connected")
	}
	cu.connected = true
	s.mx.Unlock()
	defer func() {
		s.mx.Lock()
		cu.connected = false
		s.mx.Unlock()
	}()
	// As in the runtime manager, chunking is used if the receiver supports it,
	// unless it's disabled.
	chunking := slices.Contains(first.Supports, proto.ConnectionSupports_CheckinChunking)
	if chunking && s.checkinChunkingDisabled {
		chunking = false
		s.logger.Warnf("check-in stream for component %s supports chunking, but chunking was explicitly disabled", componentID)
	}
	s.logger.Debugf("OTel receiver for component %s connected", componentID)
	s.checkedIn(componentID)

	// The receiver reports its status through the collector, so observed
	// check-ins only tell that the receiver is still connected, and which
	// configs it has.
	applied := appliedConfigs(first)
	recvDone := make(chan error, 1)
	observedCh := make(chan *proto.CheckinObserved, 1)
	go func() {
		for {
			observed, err := chunk.RecvObserved(server)
			if err != nil {
				recvDone <- err
				return
			}
			s.checkedIn(componentID)
			// only the latest check-in matters
			select {
			case <-observedCh:
			default:
			}
			observedCh <- observed
		}
	}()

	var lastSent *proto.CheckinExpected
	expected, changed := s.expected(componentID)
	for {
		if lastSent == nil || !gproto.Equal(lastSent, expected) {
			if err := runtime.SendExpectedChunked(server, withoutAppliedConfigs(expected, applied), chunking, s.maxMessageSize); err != nil {
				if !runtime.ReportableErr(err) {
					return nil
				}
				return err
			}
			lastSent = expected
		}
		select {
		case <-changed:
			expected, changed = s.expected(componentID)
		case observed := <-observedCh:
			applied = appliedConfigs(observed)
		case err := <-recvDone:
			if !runtime.ReportableErr(err) {
				return nil
			}
			return err
		case <-server.Context().Done():
			return nil
		}
	}
}

// Actions accepts the actions stream, as the client always opens it, but never
// sends any actions.
func (s *Server) Actions(server proto.ElasticAgent_ActionsServer) error {
	for {
		if _, err := server.Recv(); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}
