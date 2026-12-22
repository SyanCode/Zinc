package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// normalizeIP retire l'enrobage IPv4-dans-IPv6 et la zone.
func normalizeIP(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	return a.Unmap().WithZone("").String()
}

// limitKey est l'unité de comptage des limites : l'adresse en IPv4, le /64 en IPv6
// (un abonné dispose d'un /64 entier : compter par adresse ne limiterait rien).
func limitKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Is4() {
		return ip
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// checkKline refuse les motifs invalides ou qui viseraient tout le monde.
func checkKline(pat string) error {
	if strings.Contains(pat, "/") {
		p, err := netip.ParsePrefix(pat)
		if err != nil {
			return errors.New("Invalid CIDR range")
		}
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
			return errors.New("Refusing a range that is too wide")
		}
		return nil
	}
	if strings.Trim(pat, "*?.:") == "" {
		return errors.New("Refusing a pattern that matches everyone")
	}
	return nil
}

// klineMatch compare un motif à une IP (jokers ou CIDR) ou, sans joker, à un hôte masqué :
// les opérateurs ne voient jamais les IP réelles et bannissent donc par hôte masqué.
func klineMatch(pat, ip, host string) bool {
	if strings.Contains(pat, "/") {
		p, err := netip.ParsePrefix(pat)
		a, err2 := netip.ParseAddr(ip)
		return err == nil && err2 == nil && p.Contains(a)
	}
	return wildMatch(pat, ip) || strings.EqualFold(pat, host)
}

// klined indique si l'IP ou son hôte masqué correspond à un K-line. s.mu tenu.
func (s *Server) klined(ip, host string) bool {
	for pat := range s.klines {
		if klineMatch(pat, ip, host) {
			return true
		}
	}
	return false
}

func loadKlines(path string) (map[string]string, error) {
	m := map[string]string{}
	if path == "" {
		return m, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if m == nil { // fichier contenant "null"
		m = map[string]string{}
	}
	return m, nil
}

// saveKlines persiste les K-lines ; un échec est signalé à l'opérateur. s.mu tenu.
func (s *Server) saveKlines(c *Client) {
	if s.cfg.KlinesFile == "" {
		return
	}
	if err := writeJSON(s.cfg.KlinesFile, s.klines); err != nil {
		logf("sauvegarde des K-lines: %v", err)
		c.send(":%s NOTICE %s :K-Lines non sauvegardés (voir le journal) : effectifs jusqu'au redémarrage", s.cfg.Name, c.nick)
	}
}
