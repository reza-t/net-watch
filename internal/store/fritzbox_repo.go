package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
)

// SaveFritzBoxSnapshot persists a FRITZ!Box TR-064 snapshot.
func (s *Store) SaveFritzBoxSnapshot(ctx context.Context, snap *FritzBoxSnapshot) (int64, error) {
	mappingsJSON, _ := json.Marshal(snap.PortMappings)
	if len(snap.PortMappings) == 0 {
		mappingsJSON = []byte("[]")
	}
	hostsJSON, _ := json.Marshal(snap.Hosts)
	if len(snap.Hosts) == 0 {
		hostsJSON = []byte("[]")
	}

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO fritzbox_snapshots (
			synced_at, model_name, firmware_version, external_ipv4,
			total_port_rules, upnp_port_rules, active_hosts_count,
			port_mappings_json, hosts_json, status, error_message
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		formatTimeRFC3339(snap.SyncedAt),
		snap.ModelName,
		snap.FirmwareVersion,
		snap.ExternalIPv4,
		snap.TotalPortRules,
		snap.UPnPPortRules,
		snap.ActiveHostsCount,
		string(mappingsJSON),
		string(hostsJSON),
		snap.Status,
		snap.ErrorMessage,
	)
	if err != nil {
		return 0, fmt.Errorf("insert fritzbox_snapshots: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("get fritzbox_snapshot id: %w", err)
	}
	snap.ID = id
	return id, nil
}

// GetLatestFritzBoxSnapshot returns the newest FRITZ!Box audit snapshot.
func (s *Store) GetLatestFritzBoxSnapshot(ctx context.Context) (*FritzBoxSnapshot, error) {
	var snap FritzBoxSnapshot
	var syncedAt, mappingsJSON, hostsJSON string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, synced_at, model_name, firmware_version, external_ipv4,
			total_port_rules, upnp_port_rules, active_hosts_count,
			port_mappings_json, hosts_json, status, error_message
		FROM fritzbox_snapshots
		ORDER BY id DESC LIMIT 1`).Scan(
		&snap.ID, &syncedAt, &snap.ModelName, &snap.FirmwareVersion, &snap.ExternalIPv4,
		&snap.TotalPortRules, &snap.UPnPPortRules, &snap.ActiveHostsCount,
		&mappingsJSON, &hostsJSON, &snap.Status, &snap.ErrorMessage,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query latest fritzbox_snapshot: %w", err)
	}
	snap.SyncedAt = parseTimeRFC3339(syncedAt)
	_ = json.Unmarshal([]byte(mappingsJSON), &snap.PortMappings)
	if snap.PortMappings == nil {
		snap.PortMappings = []FritzBoxPortMapping{}
	}
	_ = json.Unmarshal([]byte(hostsJSON), &snap.Hosts)
	if snap.Hosts == nil {
		snap.Hosts = []FritzBoxHost{}
	}
	return &snap, nil
}
