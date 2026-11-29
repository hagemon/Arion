package remoteasr

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// ErrIdentityNotFound is returned by an IdentityStore when no key is stored yet.
var ErrIdentityNotFound = errors.New("remote ASR identity not found")

// IdentityStore persists a node's X25519 private key. Desktop builds back this
// with the OS credential store; future headless CLI servers can use FileIdentityStore.
type IdentityStore interface {
	LoadIdentity(role string) (*Identity, error)
	SaveIdentity(role string, id *Identity) error
	DeleteIdentity(role string) error
}

// FileIdentityStore stores X25519 identities as 0600 files inside a directory,
// suitable for headless servers and tests.
type FileIdentityStore struct {
	Dir string
}

func (s FileIdentityStore) path(role string) string {
	return filepath.Join(s.Dir, role+".key")
}

// LoadIdentity reads the identity for role.
func (s FileIdentityStore) LoadIdentity(role string) (*Identity, error) {
	raw, err := os.ReadFile(s.path(role))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrIdentityNotFound
	}
	if err != nil {
		return nil, err
	}
	return ParseIdentity(string(raw))
}

// SaveIdentity atomically writes the identity for role with 0600 permissions.
func (s FileIdentityStore) SaveIdentity(role string, id *Identity) error {
	if id == nil {
		return errInvalidIdentity
	}
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return err
	}
	return atomicWriteFile(s.path(role), []byte(id.Encode()+"\n"), 0600)
}

// DeleteIdentity removes the persisted key for role.
func (s FileIdentityStore) DeleteIdentity(role string) error {
	err := os.Remove(s.path(role))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// PairedDevice describes one authorized remote client in the server's allowlist.
// It contains only the client's public key and display metadata (never secrets).
type PairedDevice struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	PublicKey   string    `json:"publicKey"`
	Fingerprint string    `json:"fingerprint"`
	PairedAt    time.Time `json:"pairedAt"`
	LastSeenAt  time.Time `json:"lastSeenAt,omitempty"`
}

// DeviceStore manages the server's allowlist of paired client public keys.
type DeviceStore interface {
	List() []PairedDevice
	Get(id string) (PairedDevice, bool)
	Upsert(device PairedDevice) error
	Touch(id string, at time.Time) bool
	Remove(id string) (bool, error)
}

const touchPersistInterval = 60 * time.Second

// FileDeviceStore persists PairedDevice entries in a portable JSON file (or in
// memory when path is empty).
type FileDeviceStore struct {
	path string

	mu          sync.RWMutex
	devices     map[string]PairedDevice
	lastFlushed map[string]time.Time
}

// OpenFileDeviceStore loads paired devices from path (missing file starts empty).
func OpenFileDeviceStore(path string) (*FileDeviceStore, error) {
	s := &FileDeviceStore{
		path:        strings.TrimSpace(path),
		devices:     map[string]PairedDevice{},
		lastFlushed: map[string]time.Time{},
	}
	if s.path == "" {
		return s, nil
	}
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var payload struct {
		Version int            `json:"version"`
		Devices []PairedDevice `json:"devices"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	for _, d := range payload.Devices {
		pub, err := ParsePublicKey(d.PublicKey)
		if err != nil {
			continue
		}
		d.ID = DeviceIDFromPublicKey(pub)
		d.Fingerprint = FingerprintFromPublicKey(pub)
		if strings.TrimSpace(d.Name) == "" {
			d.Name = d.Fingerprint
		}
		s.devices[d.ID] = d
		s.lastFlushed[d.ID] = d.LastSeenAt
	}
	return s, nil
}

// List returns all paired devices sorted newest-paired first.
func (s *FileDeviceStore) List() []PairedDevice {
	s.mu.RLock()
	out := make([]PairedDevice, 0, len(s.devices))
	for _, d := range s.devices {
		out = append(out, d)
	}
	s.mu.RUnlock()
	slices.SortFunc(out, func(a, b PairedDevice) int {
		if a.PairedAt.After(b.PairedAt) {
			return -1
		}
		if a.PairedAt.Before(b.PairedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// Get returns the paired device with id, if authorized.
func (s *FileDeviceStore) Get(id string) (PairedDevice, bool) {
	s.mu.RLock()
	d, ok := s.devices[id]
	s.mu.RUnlock()
	return d, ok
}

// Upsert inserts or updates a paired device and flushes to disk.
func (s *FileDeviceStore) Upsert(device PairedDevice) error {
	s.mu.Lock()
	if existing, ok := s.devices[device.ID]; ok && !existing.PairedAt.IsZero() && device.PairedAt.IsZero() {
		device.PairedAt = existing.PairedAt
	}
	s.devices[device.ID] = device
	s.lastFlushed[device.ID] = device.LastSeenAt
	snapshot := s.snapshotLocked()
	s.mu.Unlock()
	return s.writeSnapshot(snapshot)
}

// Touch updates LastSeenAt for id and persists at most once per touchPersistInterval.
// Returns true if the visible timestamp updated enough to refresh observers.
func (s *FileDeviceStore) Touch(id string, at time.Time) bool {
	s.mu.Lock()
	d, ok := s.devices[id]
	if !ok {
		s.mu.Unlock()
		return false
	}
	d.LastSeenAt = at
	s.devices[id] = d
	shouldFlush := s.lastFlushed[id].IsZero() || at.Sub(s.lastFlushed[id]) >= touchPersistInterval
	var snapshot []PairedDevice
	if shouldFlush {
		s.lastFlushed[id] = at
		snapshot = s.snapshotLocked()
	}
	s.mu.Unlock()
	if shouldFlush {
		_ = s.writeSnapshot(snapshot)
	}
	return shouldFlush
}

// Remove revokes device id from the allowlist and flushes to disk.
func (s *FileDeviceStore) Remove(id string) (bool, error) {
	s.mu.Lock()
	_, exists := s.devices[id]
	if !exists {
		s.mu.Unlock()
		return false, nil
	}
	delete(s.devices, id)
	delete(s.lastFlushed, id)
	snapshot := s.snapshotLocked()
	s.mu.Unlock()
	return true, s.writeSnapshot(snapshot)
}

func (s *FileDeviceStore) snapshotLocked() []PairedDevice {
	out := make([]PairedDevice, 0, len(s.devices))
	for _, d := range s.devices {
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b PairedDevice) int {
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

func (s *FileDeviceStore) writeSnapshot(devices []PairedDevice) error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(struct {
		Version int            `json:"version"`
		Devices []PairedDevice `json:"devices"`
	}{Version: 1, Devices: devices}, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(s.path, append(raw, '\n'), 0600)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
