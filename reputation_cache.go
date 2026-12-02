package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	reputationCacheFilename = "ip_reputation_cache.json"
	maxCachedReputationIPs  = 256
)

type cachedReputation struct {
	IP            string             `json:"ip"`
	CheckedAt     time.Time          `json:"checkedAt"`
	Trust         map[string]float64 `json:"trust,omitempty"`
	Risk          *float64           `json:"risk,omitempty"`
	VerifiedIP123 bool               `json:"verifiedIP123,omitempty"`
	Country       string             `json:"country,omitempty"`
	Network       string             `json:"network,omitempty"`
	Signals       []string           `json:"signals,omitempty"`
	InfoChecked   bool               `json:"infoChecked,omitempty"`
}

type reputationCacheDisk struct {
	Version int                          `json:"version"`
	Entries map[string]*cachedReputation `json:"entries"`
}

type reputationCache struct {
	mu      sync.Mutex
	path    string
	entries map[string]*cachedReputation
	now     func() time.Time
}

func defaultReputationCachePath() (string, bool) {
	if dir := strings.TrimSpace(os.Getenv("AI_GUARD_CACHE_DIR")); dir != "" {
		if strings.EqualFold(dir, "off") {
			return "", true
		}
		return filepath.Join(dir, reputationCacheFilename), false
	}
	if dir := strings.TrimSpace(os.Getenv("AI_GUARD_VAULT_DIR")); dir != "" {
		return filepath.Join(dir, reputationCacheFilename), false
	}
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		return filepath.Join(dir, "AI Exit Guard", reputationCacheFilename), false
	}
	return "", false
}

func defaultReputationCache() *reputationCache {
	path, disabled := defaultReputationCachePath()
	if disabled {
		return nil
	}
	return newReputationCache(path)
}

func forceReputationFromEnv() bool {
	v := strings.TrimSpace(os.Getenv("AI_GUARD_FORCE_REPUTATION"))
	return v == "1" || strings.EqualFold(v, "true")
}

func newReputationCache(path string) *reputationCache {
	c := &reputationCache{
		path:    path,
		entries: make(map[string]*cachedReputation),
		now:     time.Now,
	}
	if path != "" {
		c.loadLocked()
	}
	return c
}

func sanitizeCachedReputation(key string, raw *cachedReputation) (*cachedReputation, bool) {
	if raw == nil {
		return nil, false
	}
	ipStr := raw.IP
	if ipStr == "" {
		ipStr = key
	}
	canon, err := canonical(ipStr)
	if err != nil {
		return nil, false
	}
	clean := &cachedReputation{
		IP:            canon,
		CheckedAt:     raw.CheckedAt.UTC(),
		VerifiedIP123: raw.VerifiedIP123,
		Network:       raw.Network,
		Signals:       slices.Clone(raw.Signals),
	}
	if len(raw.Trust) > 0 {
		clean.Trust = make(map[string]float64, len(raw.Trust))
		for prod, score := range raw.Trust {
			if prod != "" && score >= 0 && score <= 100 {
				clean.Trust[prod] = score
			}
		}
		if len(clean.Trust) == 0 {
			clean.Trust = nil
		}
	}
	if valid(raw.Risk) {
		r := *raw.Risk
		clean.Risk = &r
	}
	country := strings.ToUpper(strings.TrimSpace(raw.Country))
	if raw.InfoChecked && validCountry(country) {
		clean.Country = country
		clean.InfoChecked = true
	}
	return clean, true
}

func cloneCachedReputation(e *cachedReputation) cachedReputation {
	out := cachedReputation{
		IP:            e.IP,
		CheckedAt:     e.CheckedAt,
		VerifiedIP123: e.VerifiedIP123,
		Country:       e.Country,
		Network:       e.Network,
		Signals:       slices.Clone(e.Signals),
		InfoChecked:   e.InfoChecked,
	}
	if len(e.Trust) > 0 {
		out.Trust = make(map[string]float64, len(e.Trust))
		for k, v := range e.Trust {
			out.Trust[k] = v
		}
	}
	if e.Risk != nil {
		r := *e.Risk
		out.Risk = &r
	}
	return out
}

func readReputationDisk(path string) map[string]*cachedReputation {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return nil
	}
	var disk reputationCacheDisk
	if err := json.Unmarshal(data, &disk); err != nil || len(disk.Entries) == 0 {
		return nil
	}
	result := make(map[string]*cachedReputation, len(disk.Entries))
	for k, v := range disk.Entries {
		if clean, ok := sanitizeCachedReputation(k, v); ok {
			result[clean.IP] = clean
		}
	}
	return result
}

func (c *reputationCache) loadLocked() {
	loaded := readReputationDisk(c.path)
	if len(loaded) == 0 {
		return
	}
	c.entries = loaded
	c.evictLocked()
}

// mergeFromDiskLocked folds in entries written by sibling processes without losing newer in-memory data.
func (c *reputationCache) mergeFromDiskLocked() {
	if c.path == "" {
		return
	}
	diskEntries := readReputationDisk(c.path)
	for ip, diskEntry := range diskEntries {
		cur, exists := c.entries[ip]
		if !exists {
			c.entries[ip] = diskEntry
			continue
		}
		if diskEntry.CheckedAt.After(cur.CheckedAt) {
			// Preserve any trust products present only in memory.
			if len(cur.Trust) > 0 {
				if diskEntry.Trust == nil {
					diskEntry.Trust = make(map[string]float64, len(cur.Trust))
				}
				for prod, score := range cur.Trust {
					if _, has := diskEntry.Trust[prod]; !has {
						diskEntry.Trust[prod] = score
					}
				}
			}
			c.entries[ip] = diskEntry
		} else if len(diskEntry.Trust) > 0 {
			if cur.Trust == nil {
				cur.Trust = make(map[string]float64, len(diskEntry.Trust))
			}
			for prod, score := range diskEntry.Trust {
				if _, has := cur.Trust[prod]; !has {
					cur.Trust[prod] = score
				}
			}
		}
	}
}

func (c *reputationCache) GetTarget(ip, product string) (cachedReputation, bool) {
	if c == nil || product == "" {
		return cachedReputation{}, false
	}
	canon, err := canonical(ip)
	if err != nil {
		return cachedReputation{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[canon]
	if !ok || e == nil {
		return cachedReputation{}, false
	}
	score, hasTrust := e.Trust[product]
	if !hasTrust || !(score >= 0 && score <= 100) {
		return cachedReputation{}, false
	}
	if !valid(e.Risk) || !e.InfoChecked || !validCountry(e.Country) {
		return cachedReputation{}, false
	}
	return cloneCachedReputation(e), true
}

func (c *reputationCache) GetGoogle(ip string) (cachedReputation, bool) {
	if c == nil {
		return cachedReputation{}, false
	}
	canon, err := canonical(ip)
	if err != nil {
		return cachedReputation{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[canon]
	if !ok || e == nil {
		return cachedReputation{}, false
	}
	if !e.VerifiedIP123 || !valid(e.Risk) || !e.InfoChecked || !validCountry(e.Country) {
		return cachedReputation{}, false
	}
	return cloneCachedReputation(e), true
}

func (c *reputationCache) PutTarget(ip, product string, trustScore, riskScore float64, country, network string, signals []string) {
	if c == nil || product == "" {
		return
	}
	canon, err := canonical(ip)
	if err != nil {
		return
	}
	if !(trustScore >= 0 && trustScore <= 100) || !(riskScore >= 0 && riskScore <= 100) {
		return
	}
	country = strings.ToUpper(strings.TrimSpace(country))
	if !validCountry(country) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mergeFromDiskLocked()
	e := c.entries[canon]
	if e == nil {
		e = &cachedReputation{IP: canon, Trust: make(map[string]float64)}
		c.entries[canon] = e
	}
	if e.Trust == nil {
		e.Trust = make(map[string]float64)
	}
	e.IP = canon
	e.CheckedAt = c.now().UTC()
	e.Trust[product] = trustScore
	riskCopy := riskScore
	e.Risk = &riskCopy
	e.VerifiedIP123 = true
	e.Country = country
	e.Network = network
	e.Signals = slices.Clone(signals)
	e.InfoChecked = true
	c.evictLocked()
	_ = c.saveLocked()
}

func (c *reputationCache) PutGoogle(ip string, riskScore float64, country, network string, signals []string) {
	if c == nil {
		return
	}
	canon, err := canonical(ip)
	if err != nil {
		return
	}
	if !(riskScore >= 0 && riskScore <= 100) {
		return
	}
	country = strings.ToUpper(strings.TrimSpace(country))
	if !validCountry(country) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mergeFromDiskLocked()
	e := c.entries[canon]
	if e == nil {
		e = &cachedReputation{IP: canon}
		c.entries[canon] = e
	}
	e.IP = canon
	e.CheckedAt = c.now().UTC()
	riskCopy := riskScore
	e.Risk = &riskCopy
	e.VerifiedIP123 = true
	e.Country = country
	e.Network = network
	e.Signals = slices.Clone(signals)
	e.InfoChecked = true
	c.evictLocked()
	_ = c.saveLocked()
}

func (c *reputationCache) evictLocked() {
	if len(c.entries) <= maxCachedReputationIPs {
		return
	}
	type item struct {
		ip        string
		checkedAt time.Time
	}
	items := make([]item, 0, len(c.entries))
	for ip, e := range c.entries {
		items = append(items, item{ip: ip, checkedAt: e.CheckedAt})
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].checkedAt.Equal(items[j].checkedAt) {
			return items[i].checkedAt.Before(items[j].checkedAt)
		}
		return items[i].ip < items[j].ip
	})
	drop := len(c.entries) - maxCachedReputationIPs
	for i := 0; i < drop; i++ {
		delete(c.entries, items[i].ip)
	}
}

func (c *reputationCache) saveLocked() error {
	if c.path == "" {
		return nil
	}
	dir := filepath.Dir(c.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	payload := reputationCacheDisk{
		Version: 1,
		Entries: c.entries,
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".ip_reputation_cache.*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	_ = tmp.Chmod(0600)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, c.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func applyCachedTarget(r *result, product string, hit cachedReputation) {
	score := hit.Trust[product]
	trustCopy := score
	r.AssessmentIP = r.IP
	applyTrustScore(r, &trustCopy)
	if hit.Risk != nil {
		riskCopy := *hit.Risk
		r.Risk = &riskCopy
	}
	r.Country = hit.Country
	r.Network = hit.Network
	r.Signals = slices.Clone(hit.Signals)
	r.InfoChecked = true
	r.InfoUnavailable = false
}

func applyCachedGoogle(r *result, hit cachedReputation) {
	r.AssessmentIP = r.IP
	if hit.Risk != nil {
		riskCopy := *hit.Risk
		r.Risk = &riskCopy
	}
	r.Country = hit.Country
	r.Network = hit.Network
	r.Signals = slices.Clone(hit.Signals)
	r.InfoChecked = true
	r.InfoUnavailable = false
	r.Status = "google"
}
