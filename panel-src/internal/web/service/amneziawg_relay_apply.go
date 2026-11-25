package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/amneziawgnet"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

type awgRelayUpdate struct {
	update         *amneziawgnet.RelayUpdate
	previous, next *xray.InboundConfig
}

func finishAwgRelayUpdate(update *amneziawgnet.RelayUpdate, cfg *xray.InboundConfig) {
	var owner int
	var emails []string
	if cfg != nil {
		owner = cfg.AmneziaWGInboundID
		var settings struct {
			Accounts []relayAccount `json:"accounts"`
		}
		if json.Unmarshal(cfg.Settings, &settings) != nil {
			update.Finish(owner, nil, false)
			return
		}
		for _, account := range settings.Accounts {
			emails = append(emails, account.User)
		}
	}
	update.Finish(owner, emails, cfg != nil)
}

func invalidateAwgRelayReadiness(cfg *xray.Config) {
	if cfg == nil {
		return
	}
	for _, inbound := range cfg.InboundConfigs {
		if inbound.AmneziaWGRelay {
			if gate := amneziawgnet.ManagedRelayGate(inbound.Port); gate != nil {
				gate.Invalidate(inbound.AmneziaWGInboundID)
			}
		}
	}
}

func publishAwgRelayReadiness(cfg *xray.Config) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return publishAwgRelayBatch(ctx, cfg)
}

func publishAwgRelayBatch(ctx context.Context, cfg *xray.Config) error {
	invalidateAwgRelayReadiness(cfg)
	failures := make([]error, len(cfg.InboundConfigs))
	slots := make(chan struct{}, 4)
	var workers sync.WaitGroup
	for i := range cfg.InboundConfigs {
		inbound := &cfg.InboundConfigs[i]
		if !inbound.AmneziaWGRelay {
			continue
		}
		gate := amneziawgnet.ManagedRelayGate(inbound.Port)
		if gate == nil {
			continue
		}
		if err := validateAwgRelay(inbound); err != nil {
			failures[i] = fmt.Errorf("AmneziaWG relay %s not ready: %w", inbound.Tag, err)
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			failures[i] = ctx.Err()
			continue
		}
		workers.Add(1)
		go func(index int, inbound *xray.InboundConfig, gate *amneziawgnet.RelayGate) {
			defer workers.Done()
			defer func() { <-slots }()
			failures[index] = publishAwgRelay(ctx, inbound, gate)
		}(i, inbound, gate)
	}
	workers.Wait()
	err := errors.Join(failures...)
	if err != nil {
		(&XrayService{}).markNeedReconcileDeferred()
	}
	return err
}

func publishAwgRelay(ctx context.Context, inbound *xray.InboundConfig, gate *amneziawgnet.RelayGate) error {
	update, err := gate.BeginUpdate(ctx)
	if err != nil {
		return fmt.Errorf("publish AmneziaWG relay %s readiness: %w", inbound.Tag, err)
	}
	for {
		err = verifyAwgRelayContext(ctx, nil, inbound)
		if err == nil || ctx.Err() != nil {
			break
		}
		select {
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
		}
	}
	if err != nil {
		update.Finish(inbound.AmneziaWGInboundID, nil, false)
		return fmt.Errorf("AmneziaWG relay %s not ready: %w", inbound.Tag, err)
	}
	finishAwgRelayUpdate(update, inbound)
	return nil
}

func unavailableAwgRepairs(cfg *xray.Config) []xray.InboundReplacement {
	var repairs []xray.InboundReplacement
	for i := range cfg.InboundConfigs {
		inbound := &cfg.InboundConfigs[i]
		if !inbound.AmneziaWGRelay {
			continue
		}
		gate := amneziawgnet.ManagedRelayGate(inbound.Port)
		if gate != nil && !gate.ReadyFor(inbound.AmneziaWGInboundID) {
			repairs = append(repairs, xray.InboundReplacement{Previous: inbound, Next: inbound})
		}
	}
	return repairs
}

func repairUnavailableAwgRelays(cfg *xray.Config, apiPort int) error {
	repairs := unavailableAwgRepairs(cfg)
	if len(repairs) == 0 {
		return nil
	}
	api := &xray.XrayAPI{}
	if err := api.Init(apiPort); err != nil {
		(&XrayService{}).markNeedReconcileDeferred()
		return err
	}
	defer api.Close()
	err := applyAwgRelayReplacements(api, repairs)
	if err != nil {
		(&XrayService{}).markNeedReconcileDeferred()
	}
	return err
}

func applyAwgRelayReplacements(api *xray.XrayAPI, changes []xray.InboundReplacement) error {
	var failures error
	for _, group := range groupAwgRelayChanges(changes) {
		failures = errors.Join(failures, applyAwgRelayGroup(api, group))
	}
	return failures
}

func groupAwgRelayChanges(changes []xray.InboundReplacement) [][]xray.InboundReplacement {
	parent := make([]int, len(changes))
	for i := range parent {
		parent[i] = i
	}
	root := func(i int) int {
		for parent[i] != i {
			i = parent[i]
		}
		return i
	}
	ports, owners := make(map[int]int), make(map[int]int)
	tags := make(map[string]int)
	for i, change := range changes {
		for _, inbound := range []*xray.InboundConfig{change.Previous, change.Next} {
			if inbound == nil {
				continue
			}
			if j, ok := ports[inbound.Port]; ok {
				parent[root(i)] = root(j)
			}
			ports[inbound.Port] = i
			if j, ok := tags[inbound.Tag]; ok {
				parent[root(i)] = root(j)
			}
			tags[inbound.Tag] = i
			if inbound.AmneziaWGInboundID != 0 {
				if j, ok := owners[inbound.AmneziaWGInboundID]; ok {
					parent[root(i)] = root(j)
				}
				owners[inbound.AmneziaWGInboundID] = i
			}
		}
	}
	var groups [][]xray.InboundReplacement
	indices := make(map[int]int)
	for i, change := range changes {
		key := root(i)
		index, exists := indices[key]
		if !exists {
			index = len(groups)
			indices[key] = index
			groups = append(groups, nil)
		}
		groups[index] = append(groups[index], change)
	}
	return groups
}

func awgRequiresOrdinaryRemoval(old *xray.Config, changes []xray.InboundReplacement) bool {
	for _, change := range changes {
		if change.Next == nil {
			continue
		}
		for _, inbound := range old.InboundConfigs {
			if !inbound.AmneziaWGRelay && relayBindsOverlap(inbound, *change.Next) {
				return true
			}
		}
	}
	return false
}

func validateAwgRelay(inbound *xray.InboundConfig) error {
	var settings struct {
		Auth     string         `json:"auth"`
		Accounts []relayAccount `json:"accounts"`
	}
	if err := json.Unmarshal(inbound.Settings, &settings); err != nil {
		return err
	}
	if inbound.Protocol != "socks" || settings.Auth != "password" || string(inbound.Listen) != `"127.0.0.1"` {
		return errors.New("AmneziaWG relay must require authentication on loopback")
	}
	for _, account := range settings.Accounts {
		if len(account.User) == 0 || len(account.User) > 255 || len(account.Pass) == 0 || len(account.Pass) > 255 {
			return errors.New("AmneziaWG relay credentials exceed SOCKS5 bounds")
		}
	}
	return nil
}

type awgRelayTransaction struct{ states map[int]*awgRelayUpdate }

func (t *awgRelayTransaction) finish() {
	for _, state := range t.states {
		if state.update != nil {
			finishAwgRelayUpdate(state.update, state.next)
		}
	}
}

func (t *awgRelayTransaction) rollback(api *xray.XrayAPI, changes []xray.InboundReplacement) error {
	reverse := make([]xray.InboundReplacement, 0, len(changes))
	for i := len(changes) - 1; i >= 0; i-- {
		reverse = append(reverse, xray.InboundReplacement{Previous: changes[i].Next, Next: changes[i].Previous})
	}
	err := replaceAwgRelaySet(api, reverse)
	for _, state := range t.states {
		state.next = state.previous
		if err != nil {
			state.next = nil
		}
	}
	return err
}

func applyAwgRelayGroup(api *xray.XrayAPI, changes []xray.InboundReplacement) error {
	transaction, err := stageAwgRelayGroup(api, changes)
	if transaction != nil {
		transaction.finish()
	}
	return err
}

func stageAwgRelayGroup(api *xray.XrayAPI, changes []xray.InboundReplacement) (*awgRelayTransaction, error) {
	for _, change := range changes {
		if change.Next != nil {
			if err := validateAwgRelay(change.Next); err != nil {
				return nil, fmt.Errorf("AmneziaWG relay %s update: %w", change.Next.Tag, err)
			}
		}
	}
	states := make(map[int]*awgRelayUpdate)
	for _, change := range changes {
		for _, cfg := range []*xray.InboundConfig{change.Previous, change.Next} {
			if cfg != nil && states[cfg.Port] == nil {
				states[cfg.Port] = &awgRelayUpdate{}
			}
		}
		if old := change.Previous; old != nil {
			if states[old.Port].previous == nil {
				states[old.Port].previous = old
			}
			states[old.Port].next = nil
		}
	}
	for _, change := range changes {
		if next := change.Next; next != nil {
			states[next.Port].next = next
		}
	}
	ports := make([]int, 0, len(states))
	for port := range states {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, port := range ports {
		gate := amneziawgnet.ManagedRelayGate(port)
		if gate == nil {
			continue
		}
		update, err := gate.BeginUpdate(ctx)
		if err != nil {
			for _, state := range states {
				if state.update != nil {
					state.update.Cancel()
				}
			}
			return nil, fmt.Errorf("pause AmneziaWG relay: %w", err)
		}
		states[port].update = update
	}
	transaction := &awgRelayTransaction{states: states}
	if err := replaceAwgRelaySet(api, changes); err != nil {
		rollbackErr := transaction.rollback(api, changes)
		return transaction, errors.Join(fmt.Errorf("AmneziaWG relay update: %w", err), rollbackErr)
	}
	return transaction, nil
}

func replaceAwgRelaySet(api *xray.XrayAPI, changes []xray.InboundReplacement) error {
	removed := make(map[string]bool)
	for _, change := range changes {
		inbound := change.Previous
		if inbound == nil {
			inbound = change.Next
		}
		if inbound == nil || removed[inbound.Tag] {
			continue
		}
		if err := api.DelInbound(inbound.Tag); err != nil && !xray.IsMissingHandlerErr(err) {
			return err
		}
		removed[inbound.Tag] = true
	}
	for _, change := range changes {
		if change.Next == nil {
			continue
		}
		raw, err := json.Marshal(change.Next)
		if err != nil {
			return err
		}
		if err := api.AddInbound(raw); err != nil {
			return err
		}
		if err := verifyAwgRelay(change.Previous, change.Next); err != nil {
			return err
		}
	}
	return nil
}

func verifyAwgRelay(previous, next *xray.InboundConfig) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return verifyAwgRelayContext(ctx, previous, next)
}

func verifyAwgRelayContext(ctx context.Context, previous, next *xray.InboundConfig) error {
	var settings struct {
		Auth     string         `json:"auth"`
		Accounts []relayAccount `json:"accounts"`
	}
	if err := json.Unmarshal(next.Settings, &settings); err != nil {
		return err
	}
	if settings.Auth != "password" || string(next.Listen) != `"127.0.0.1"` {
		return errors.New("AmneziaWG relay must require authentication on loopback")
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(next.Port))
	wanted := make(map[string]string, len(settings.Accounts))
	for _, account := range settings.Accounts {
		wanted[account.User] = account.Pass
	}
	unknown := "_awg_probe_" + strconv.FormatInt(time.Now().UnixNano(), 10)
	for wanted[unknown] != "" {
		unknown += "_"
	}
	accepted, err := probeRelayAccount(ctx, addr, relayAccount{User: unknown, Pass: "invalid"})
	if err != nil {
		return err
	}
	if accepted {
		return errors.New("AmneziaWG relay accepted an unknown account")
	}
	for _, account := range settings.Accounts {
		accepted, err := probeRelayAccount(ctx, addr, account)
		if err != nil {
			return err
		}
		if !accepted {
			return errors.New("AmneziaWG relay did not install every configured account")
		}
	}
	if previous != nil {
		var old struct {
			Accounts []relayAccount `json:"accounts"`
		}
		if err := json.Unmarshal(previous.Settings, &old); err != nil {
			return err
		}
		for _, account := range old.Accounts {
			if len(account.User) == 0 || len(account.User) > 255 || len(account.Pass) == 0 || len(account.Pass) > 255 {
				continue
			}
			if password, exists := wanted[account.User]; exists && password == account.Pass {
				continue
			}
			accepted, err := probeRelayAccount(ctx, addr, account)
			if err != nil {
				return err
			}
			if accepted {
				return errors.New("AmneziaWG relay retained a removed account")
			}
		}
	}
	return nil
}

type stagedAwgRelay struct {
	transaction *awgRelayTransaction
	changes     []xray.InboundReplacement
	changed     bool
}

type awgHotReconcile struct {
	effective *xray.Config
	staged    []*stagedAwgRelay
}

func (r *awgHotReconcile) finish() {
	if r == nil {
		return
	}
	for _, group := range r.staged {
		if group.transaction != nil {
			group.transaction.finish()
		}
	}
}

func (r *awgHotReconcile) rollback(api *xray.XrayAPI) error {
	if r == nil {
		return nil
	}
	var failures error
	for _, group := range r.staged {
		if group.changed && group.transaction != nil {
			failures = errors.Join(failures, group.transaction.rollback(api, group.changes))
			group.changed = false
		}
	}
	return failures
}

func reconcileAwgHotConfig(api *xray.XrayAPI, old, desired *xray.Config, changes []xray.InboundReplacement) (*awgHotReconcile, error) {
	if len(changes) == 0 {
		result := &awgHotReconcile{effective: desired}
		if err := applyAwgRelayReplacements(api, unavailableAwgRepairs(old)); err != nil {
			return result, fmt.Errorf("repair AmneziaWG relay: %w", err)
		}
		return result, nil
	}
	result := &awgHotReconcile{}
	var failures error
	deferredSet := make(map[int]bool)
	for _, group := range groupAwgRelayChanges(changes) {
		transaction, err := stageAwgRelayGroup(api, group)
		if transaction != nil {
			result.staged = append(result.staged, &stagedAwgRelay{transaction: transaction, changes: group, changed: err == nil})
		}
		if err != nil {
			failures = errors.Join(failures, err)
			for _, c := range group {
				if c.Previous != nil {
					deferredSet[c.Previous.AmneziaWGInboundID] = true
				}
				if c.Next != nil {
					deferredSet[c.Next.AmneziaWGInboundID] = true
				}
			}
		}
	}
	effective := *desired
	if len(deferredSet) == 0 {
		result.effective = &effective
		return result, failures
	}
	prevByTag := make(map[string]xray.InboundConfig)
	for _, ib := range old.InboundConfigs {
		if ib.AmneziaWGRelay {
			prevByTag[ib.Tag] = ib
		}
	}
	kept := make([]xray.InboundConfig, 0, len(desired.InboundConfigs))
	seen := make(map[string]bool)
	for _, ib := range desired.InboundConfigs {
		if ib.AmneziaWGRelay && deferredSet[ib.AmneziaWGInboundID] {
			if prev, ok := prevByTag[ib.Tag]; ok {
				kept = append(kept, prev)
				seen[ib.Tag] = true
			}
			continue
		}
		kept = append(kept, ib)
		seen[ib.Tag] = true
	}
	for tag, prev := range prevByTag {
		if deferredSet[prev.AmneziaWGInboundID] && !seen[tag] {
			kept = append(kept, prev)
		}
	}
	effective.InboundConfigs = kept
	result.effective = &effective
	return result, failures
}
