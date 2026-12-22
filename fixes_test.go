package main

import (
	"crypto/tls"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func operator(t *testing.T, s *Server, nick string) *tc {
	o := reg(t, s, nick)
	o.send("OPER root oper-password")
	o.expect(" 381 ")
	return o
}

// flakyListener renvoie une erreur passagère au premier Accept.
type flakyListener struct {
	net.Listener
	failed bool
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if !l.failed {
		l.failed = true
		return nil, errors.New("too many open files")
	}
	return l.Listener.Accept()
}

func TestAcceptSurvivesTransientError(t *testing.T) {
	cfg := testServer(t, false).cfg
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	s.ln = &flakyListener{Listener: s.ln}
	go s.Serve()
	t.Cleanup(s.Close)
	reg(t, s, "ann")
}

func TestCloseNotifiesAndDoesNotHang(t *testing.T) {
	s := testServer(t, false)
	a := reg(t, s, "ann")
	dial(t, s) // connecté mais jamais enregistré
	raw, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close() // handshake jamais commencé
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	s.Close()
	if d := time.Since(start); d > closeGrace+2*time.Second {
		t.Fatalf("arrêt trop long: %v", d)
	}
	a.expect("Server shutting down")
}

func TestDie(t *testing.T) {
	s := testServer(t, false)
	o := operator(t, s, "opr")
	o.send("DIE")
	o.expect("Server shutting down")
}

func TestPingTimeout(t *testing.T) {
	s := testServer(t, false)
	s.cfg.PingInterval = 1
	a := reg(t, s, "ann")
	a.expect("PING :")
	a.send("PONG x")
	a.expect("PING :")
	a.expect("Ping timeout")
}

func TestAccountNickNotSquattable(t *testing.T) {
	s := testServer(t, true)
	sq := dial(t, s)
	sq.send("NICK alice")
	sq.send("PING sync")
	sq.expect("PONG")
	a := dial(t, s)
	a.send("PASS alice:correct horse battery")
	a.send("NICK alice")
	a.send("USER a 0 * :a")
	a.expect(" 001 ")
	sq.expect("reclaimed")
}

func TestUserStoreSeesExternalChanges(t *testing.T) {
	s := testServer(t, false)
	cli, err := LoadUsers(s.cfg.UsersFile) // simule "zinc useradd" dans un autre processus
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Set("bob", "mot-de-passe-bob"); err != nil {
		t.Fatal(err)
	}
	if err := s.users.Change("alice", "nouveau-mot-de-passe"); err != nil {
		t.Fatal(err)
	}
	if err := cli.Reload(); err != nil {
		t.Fatal(err)
	}
	if !cli.Verify("bob", "mot-de-passe-bob") || !cli.Verify("alice", "nouveau-mot-de-passe") {
		t.Fatal("modification externe perdue")
	}
	if err := cli.Delete("alice"); err != nil {
		t.Fatal(err)
	}
	if s.users.Change("alice", "encore-un-mot-de-passe") == nil {
		t.Fatal("un compte supprimé a été ressuscité")
	}
	if s.users.Set("carl", strings.Repeat("x", maxPasswordLen+1)) == nil {
		t.Fatal("mot de passe trop long accepté")
	}
	if fi, _ := os.Stat(s.cfg.UsersFile); fi.Mode().Perm() != 0o600 {
		t.Fatalf("droits: %v", fi.Mode())
	}
}

func TestRehashDropsDeletedAccountAndReloadsCert(t *testing.T) {
	s := testServer(t, true)
	x := dial(t, s)
	x.send("PASS alice:correct horse battery")
	x.send("NICK alice")
	x.send("USER a 0 * :a")
	x.expect(" 001 ")
	fp := func() string {
		c, err := tls.Dial("tcp", s.Addr(), &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return string(c.ConnectionState().PeerCertificates[0].Raw)
	}
	before := fp()
	if err := generateSelfSigned(s.cfg); err != nil {
		t.Fatal(err)
	}
	if err := s.users.Delete("alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.Rehash(); err != nil {
		t.Fatal(err)
	}
	x.expect("Account removed")
	if fp() == before {
		t.Fatal("certificat non rechargé")
	}
}

func TestKlineByCloakPersists(t *testing.T) {
	s := testServer(t, false)
	o, v := operator(t, s, "opr"), reg(t, s, "vic")
	o.send("KLINE 0.0.0.0/0 x")
	o.expect("too wide")
	o.send("KLINE *.* x")
	o.expect("everyone")
	host := s.cloak("127.0.0.1")
	o.send("KLINE " + host + " :trop de spam")
	o.expect("K-Line ajouté")
	v.expect("K-Lined: trop de spam")
	o.send("KLINE")
	if l := o.expect(" 216 "); !strings.Contains(l, host) {
		t.Fatalf("liste: %q", l)
	}
	k, err := loadKlines(s.cfg.KlinesFile)
	if err != nil || k[host] != "trop de spam" {
		t.Fatalf("non persisté: %v %v", k, err)
	}
	o.send("UNKLINE " + host)
	o.expect("K-Line retiré")
	if k, _ := loadKlines(s.cfg.KlinesFile); len(k) != 0 {
		t.Fatalf("retrait non persisté: %v", k)
	}
}

func TestAddresses(t *testing.T) {
	if limitKey("2001:db8::1") != limitKey("2001:db8::ffff:2") || limitKey("2001:db8::1") == limitKey("2001:db8:0:1::1") {
		t.Fatal("les adresses IPv6 doivent être groupées par /64")
	}
	if limitKey(normalizeIP("::ffff:192.0.2.1")) != "192.0.2.1" {
		t.Fatal("IPv4 dans IPv6 non normalisée")
	}
	if !klineMatch("2001:db8::/32", "2001:db8::1", "h") || klineMatch("10.0.0.0/8", "192.0.2.1", "h") {
		t.Fatal("CIDR incorrect")
	}
}

func TestThrottleNotResetBySuccess(t *testing.T) {
	s := testServer(t, false)
	s.throttle.max = 2
	try := func(pw string) string {
		x := dial(t, s)
		sasl(x, "", "alice", pw)
		return x.expect(" 90")
	}
	try("mauvais")
	if !strings.Contains(try("correct horse battery"), " 900 ") {
		t.Fatal("connexion valide refusée")
	}
	try("mauvais")
	if !strings.Contains(try("correct horse battery"), " 904 ") {
		t.Fatal("la réussite a remis le compteur à zéro")
	}
}

func TestCapNegotiation(t *testing.T) {
	s := testServer(t, false)
	x := dial(t, s)
	x.send("CAP LS")
	if l := x.expect(" LS "); strings.Contains(l, "sasl=") {
		t.Fatalf("valeur de capacité envoyée à un client pré-302: %q", l)
	}
	x.send("CAP LS 302")
	x.expect("sasl=PLAIN,EXTERNAL")

	y := dial(t, s) // REQ sans LS suspend aussi l'enregistrement
	y.send("CAP REQ :sasl")
	y.expect("ACK")
	y.send("NICK yan")
	y.send("USER y 0 * :y")
	y.send("PING sync")
	if l := y.expect(" "); !strings.Contains(l, "PONG") {
		t.Fatalf("enregistré avant CAP END: %q", l)
	}
	y.send("CAP END")
	y.expect(" 001 ")
}

func TestModeArguments(t *testing.T) {
	s := testServer(t, false)
	a, b := reg(t, s, "ann"), reg(t, s, "bob")
	a.send("JOIN #m")
	a.expect(" 366 ")
	b.send("JOIN #m")
	b.expect(" 366 ")
	a.send("MODE #m +k cle")
	a.expect("+k cle")
	a.send("MODE #m -k+o cle bob")
	a.expect("-k+o * bob")
	a.send("MODE #m +k :a b")
	a.send("MODE #m +i")
	if l := a.expect("MODE #m"); !strings.HasSuffix(l, "MODE #m +i\r\n") {
		t.Fatalf("%q", l)
	}
}

func TestInviteByMemberDoesNotBypassBan(t *testing.T) {
	s := testServer(t, false)
	a, b, v := reg(t, s, "ann"), reg(t, s, "bob"), reg(t, s, "vic")
	a.send("JOIN #i")
	a.expect(" 366 ")
	b.send("JOIN #i")
	b.expect(" 366 ")
	a.send("MODE #i +b vic")
	a.expect("+b vic")
	b.send("INVITE vic #i")
	v.expect("INVITE vic #i")
	v.send("JOIN #i")
	v.expect(" 474 ")
	a.send("INVITE vic #i")
	v.expect("INVITE vic #i")
	v.send("JOIN #i")
	v.expect(" 366 ")
}

func TestVerifyHashRejectsEmptyKey(t *testing.T) {
	if verifyHash("x", "pbkdf2-sha256$1000$AAAA$") {
		t.Fatal("un hash tronqué accepte n'importe quel mot de passe")
	}
}

func TestCheckFiles(t *testing.T) {
	cfg := testServer(t, false).cfg
	if err := checkFiles(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Opers = map[string]string{"root": "pbkdf2-sha256$600000$..."}
	if checkFiles(cfg) == nil {
		t.Fatal("hash d'opérateur invalide accepté")
	}
}
