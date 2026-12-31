// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/miekg/dns"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"lumen.local/agent/core"
)

const (
	version = "0.1.10"
	svcName = "LUMEN"
)

// Everything lives in Program Files, where a standard user cannot write.
func home() string {
	d, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		d = `C:\Program Files`
	}
	return filepath.Join(d, "LUMEN")
}

type State struct {
	Hub       *Hub                `json:"hub,omitempty"`
	OldDNS    map[string]string   `json:"old_dns"`
	OldPolicy map[string]string   `json:"old_policy"`
	VPNDNS    map[string][]string `json:"vpn_dns,omitempty"`

	// The family chose Christian help in the panel. Kept for when we are away.
	Catholic bool `json:"catholic,omitempty"`

	tries map[string]int // DNS resets per VPN adapter, this run only
}

func statePath() string { return filepath.Join(home(), "estado.json") }

func loadState() (*State, error) {
	st := &State{tries: map[string]int{}}
	b, err := os.ReadFile(statePath())
	if err == nil {
		err = json.Unmarshal(b, st)
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if st.OldDNS == nil {
		st.OldDNS = map[string]string{}
	}
	if st.VPNDNS == nil {
		st.VPNDNS = map[string][]string{}
	}
	if st.OldPolicy == nil {
		st.OldPolicy = map[string]string{}
	}
	return st, err
}

func (s *State) save() error {
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	tmp := statePath() + ".tmp"
	if err = writePrivate(tmp, b); err != nil {
		return err
	}
	return os.Rename(tmp, statePath())
}

// writePrivate writes a file only SYSTEM and administrators can open: the state
// holds the key of the home LUMEN. The file is born locked and closed to others:
// a handle opened a moment before the lock would keep reading.
func writePrivate(path string, b []byte) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return &os.PathError{Op: "create", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	_, err = f.Write(b)
	return errors.Join(err, f.Sync(), f.Close())
}

func main() {
	name, _ := os.Hostname()
	core.About = version + " " + name
	if in, _ := svc.IsWindowsService(); in {
		runService()
		return
	}
	self, selfErr = holdSelf()
	menu()
}

// ================================================================ service ==

type service struct{}

func runService() {
	p := filepath.Join(home(), "lumen.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 1<<20 {
		_ = os.Rename(p, p+".antigo")
	}
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		log.SetOutput(f)
	}
	if err := svc.Run(svcName, service{}); err != nil {
		log.Print("servico: ", err)
	}
}

func (service) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop, err := protect(ctx)
	if err != nil {
		log.Print("nao iniciou: ", err)
		return true, 1 // the recovery policy starts us again
	}
	defer stop()
	const accept = svc.AcceptStop | svc.AcceptShutdown
	st <- svc.Status{State: svc.Running, Accepts: accept}
	for c := range req {
		switch c.Cmd {
		case svc.Interrogate:
			st <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			st <- svc.Status{State: svc.StopPending}
			return false, 0
		}
	}
	return false, 0
}

// protect starts the filter and only then points Windows at it.
func protect(ctx context.Context) (stop func(), err error) {
	state, err := loadState()
	if err != nil {
		return nil, fmt.Errorf("estado: %w", err)
	}
	e := core.New(filepath.Join(home(), "listas"))
	e.Logf = log.Printf
	if err := e.Load(); err != nil {
		log.Print("listas: ", err)
	}
	var lastHelp atomic.Int64
	e.OnAdult = func() {
		now, last := time.Now().Unix(), lastHelp.Load()
		if now-last < 30*60 || !lastHelp.CompareAndSwap(last, now) {
			return
		}
		go func() {
			if err := showHelp(filepath.Join(home(), "ajuda.html")); err != nil {
				log.Print("pagina de ajuda: ", err)
			}
		}()
	}

	stop4, v4, err := listenLocal(e)
	if err != nil {
		// Someone else holds the port. Never leave Windows asking them: any
		// user may open port 53, and would answer for the whole computer.
		if as, err2 := adapters(); err2 == nil {
			_, err2 = pinDNS(state, as, nowhere4, nowhere6)
			err = errors.Join(err, err2)
			flushDNS()
		}
		return nil, err
	}
	v6 := &local6{listen: func() (func(), error) { return e.Listen("[::1]:53") }}
	if addr := v6.addr(); addr != "::1" {
		log.Print("IPv6 local ocupado, o DNS por IPv6 fica desligado ate liberar: ", v6.err)
	}
	n, _ := e.Counts()
	log.Printf("LUMEN %s no ar em %s, %d dominios adultos", version, v4, n)

	go guard(ctx, e, state, v4, v6)
	go refresh(ctx, e)
	return func() { stop4(); v6.close() }, nil
}

// Addresses where nobody answers: reserved for documentation and for discarding
// (RFC 5737 and 6666), and closed in the firewall as well.
const (
	nowhere4 = "192.0.2.1"
	nowhere6 = "100::1"
)

// local6 is our server on ::1. While another program holds that port, Windows
// is pointed nowhere over IPv6, and we keep trying to get it back.
type local6 struct {
	listen func() (stop func(), err error)
	mu     sync.Mutex
	stop   func()
	closed bool
	err    error
}

func (l *local6) addr() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stop == nil && !l.closed {
		l.stop, l.err = l.listen()
	}
	if l.stop == nil || l.err != nil {
		l.stop = nil
		return nowhere6
	}
	return "::1"
}

func (l *local6) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed = true; l.stop != nil {
		l.stop()
	}
}

// listenLocal avoids a clash with Hyper-V/WSL, which may already hold 127.0.0.1:53.
func listenLocal(e *core.Engine) (func(), string, error) {
	var errs []error
	for _, ip := range []string{"127.0.0.1", "127.0.0.53"} {
		stop, err := e.Listen(net.JoinHostPort(ip, "53"))
		if err == nil {
			return stop, ip, nil
		}
		errs = append(errs, err)
	}
	return nil, "", fmt.Errorf("porta 53 ocupada: %w", errors.Join(errs...))
}

func writeHelp(catholic bool) error {
	p := filepath.Join(home(), "ajuda.html")
	if err := os.WriteFile(p+".tmp", helpPage(catholic), 0o644); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

func guard(ctx context.Context, e *core.Engine, st *State, v4 string, v6 *local6) {
	openFor := "?" // DNS servers the firewall rules leave open
	hubIP := ""
	last := map[string]string{}
	report := func(what string, err error) {
		s := ""
		if err != nil {
			s = err.Error()
		}
		if s != "" && last[what] != s {
			log.Printf("%s: %s", what, s)
		}
		last[what] = s
	}
	for tick := 0; ; tick++ {
		as, err := adapters()
		report("adaptadores", err)
		if err != nil {
			as = nil
		}
		if tick%4 == 0 {
			ip, catholic := locateHub(ctx, st, as)
			switch {
			case ip != "":
				if ip != st.Hub.IP {
					st.Hub.IP = ip
					report("estado", st.save())
				}
				if catholic != st.Catholic {
					st.Catholic = catholic
					report("estado", st.save())
					report("pagina de ajuda", writeHelp(catholic))
				}
				e.SetHub(ip, st.Hub.Key)
			case st.Hub != nil && !st.Hub.Key.Valid() && st.Hub.MAC != "" && macOf(st.Hub.IP) == st.Hub.MAC:
				e.SetHub(st.Hub.IP, core.Key{}) // only so that lumen.local opens the panel
			default:
				e.SetHub("", core.Key{})
			}
			if ip != hubIP {
				log.Printf("LUMEN de casa: %q", ip)
				hubIP = ip
			}
			_, err := lockBrowsers(st)
			report("navegadores", err)
		}
		v := e.SetVPN(learnVPN(st, as))
		open := v.Servers // the LUMEN is asked on its own sealed port: 53 stays shut
		if want := strings.Join(open, ","); want != openFor || tick%4 == 0 && !portsClosed() {
			if openFor != "?" {
				log.Printf("regras de firewall refeitas (DNS da VPN de trabalho %v)", v.Servers)
			}
			err := closePorts(open...)
			report("firewall", err)
			if openFor = want; err != nil {
				openFor = "?"
			}
		}
		changed, err := pinDNS(st, as, v4, v6.addr())
		report("dns", err)
		if changed {
			flushDNS()
		}
		if changed && tick > 0 {
			log.Print("DNS tinha sido trocado, voltei para o LUMEN")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// locateHub returns the hub address when we are at home, "" otherwise.
func locateHub(ctx context.Context, st *State, as []adapter) (ip string, catholic bool) {
	if st.Hub == nil {
		return "", false
	}
	return locate(st.Hub, routers(as), func(ip string) (bool, error) { return st.Hub.Key.Probe(ctx, ip) }, findHub)
}

func refresh(ctx context.Context, e *core.Engine) {
	wait := time.Minute
	if fi, err := os.Stat(filepath.Join(e.Dir, "adulto.bin")); err == nil {
		wait = max(wait, min(24*time.Hour, 24*time.Hour-time.Since(fi.ModTime())))
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = 24 * time.Hour
		if err := e.Update(ctx); err != nil {
			log.Print("atualizacao: ", err)
			wait = time.Hour
		}
		a, b := e.Counts()
		log.Printf("listas: %d adultos, %d contorno", a, b)
	}
}

// =================================================================== menu ==

var stdin = bufio.NewReader(os.Stdin)

func ask(q string) string {
	fmt.Print(q)
	s, _ := stdin.ReadString('\n')
	return strings.TrimSpace(s)
}

func menu() {
	fmt.Printf("\n  LUMEN para Windows %s (versao de teste)\n\n", version)
	fmt.Println("  1  Instalar")
	fmt.Println("  2  Ver se esta protegendo")
	fmt.Println("  3  Desinstalar e deixar tudo como era")
	fmt.Println("  4  Ligar ao LUMEN de casa, ou trocar a rede de casa")
	fmt.Println()
	var err error
	switch ask("  Digite o numero e aperte Enter: ") {
	case "1":
		err = install()
	case "2":
		err = status()
	case "3":
		err = uninstall()
	case "4":
		err = changeHome()
	default:
		fmt.Println("  Nada foi feito.")
	}
	if err != nil {
		fmt.Println("\n  Deu erro:", err)
	}
	ask("\n  Aperte Enter para fechar.")
}

// pairHub ties this computer to the LUMEN on this network and saves the network
// as home. nil with no error means the person chose to go on without it. A key
// that still opens the LUMEN is kept, so moving house needs no new code.
func pairHub(old *Hub) (*Hub, bool, error) {
	ctx := context.Background()
	ip, err := findHub()
	for err != nil || !isLumen(ip) {
		fmt.Println("        Nao achei sozinho.")
		ip = ask("        Digite o IP do LUMEN (ex.: 192.168.1.50), ou so Enter para seguir sem ele: ")
		if ip == "" {
			return nil, false, nil
		}
		if err = nil; !isLumen(ip) {
			fmt.Println("        Nao tem um LUMEN respondendo em", ip)
		}
	}
	fmt.Println("        Achei:", ip)
	fmt.Println("        Confira se e o mesmo IP que o painel mostra em Aparelho, no celular ou PC")
	fmt.Println("        onde voce ja usa o painel. Outra pessoa na rede pode se passar pelo LUMEN.")
	if x := ask("        Se for, aperte Enter. Se nao for, digite o IP certo: "); x != "" {
		if ip = x; !isLumen(ip) {
			return nil, false, errors.New("nao tem um LUMEN respondendo em " + ip)
		}
	}
	as, err := adapters()
	if err != nil {
		return nil, false, err
	}
	gw := ""
	for _, a := range as { // the router of the network where the LUMEN is
		if !a.vpn && len(a.gw4) > 0 && a.has(ip) {
			gw = macOf(a.gw4[0])
		}
	}
	if gw == "" {
		return nil, false, errors.New("nao li a identidade do roteador. O PC e o LUMEN precisam estar na mesma rede, com a VPN desligada")
	}
	if old != nil && old.Key.Valid() {
		if c, err := old.Key.Probe(ctx, ip); err == nil {
			return &Hub{IP: ip, Key: old.Key, Net: gw, MAC: macOf(ip)}, c, nil
		}
	}
	fmt.Println("        No painel (http://" + ip + "), entre com o PIN, abra Instalacao e")
	fmt.Println("        clique em Gerar codigo, em Computadores com o app.")
	for {
		code := ask("        Digite o codigo, ou so Enter para seguir sem o LUMEN: ")
		if code == "" {
			return nil, false, nil
		}
		key, err := core.KeyFromCode(code)
		if err != nil {
			fmt.Println("        Nao parece certo:", err)
			continue
		}
		c, err := key.Probe(ctx, ip)
		if err == nil {
			fmt.Println("        Ligado. A conversa com o LUMEN agora e criptografada.")
			return &Hub{IP: ip, Key: key, Net: gw, MAC: macOf(ip)}, c, nil
		}
		fmt.Println("        O LUMEN nao aceitou. Confira o codigo ou gere outro (vale 10 minutos).")
		fmt.Println("        O LUMEN precisa estar na versao 0.1.12 ou mais nova.")
	}
}

// changeHome is how a person says "this network is home now".
func changeHome() error {
	s, err := openService()
	if err != nil {
		fmt.Println("\n  O LUMEN nao esta instalado. Use a opcao 1.")
		return nil
	}
	defer s.Close()
	st, err := loadState()
	if err != nil {
		return err
	}
	fmt.Println("\n  Isto troca a rede de casa pela rede em que este computador esta AGORA.")
	fmt.Println("  Fora dela, o computador continua protegido, mas nao procura o LUMEN.")
	if a := strings.ToLower(ask("  Voce esta em casa e quer continuar? Digite sim: ")); a != "sim" && a != "s" {
		fmt.Println("  Nada mudou.")
		return nil
	}
	fmt.Println("        Procurando o LUMEN nesta rede...")
	h, catholic, err := pairHub(st.Hub)
	if err != nil {
		return err
	}
	if h == nil {
		fmt.Println("  Nada mudou.")
		return nil
	}
	if err := stopService(s); err != nil {
		return err
	}
	// Read again: the service may have saved while we were talking.
	if st, err = loadState(); err == nil {
		st.Hub, st.Catholic = h, catholic
		err = errors.Join(st.save(), writeHelp(catholic))
	}
	if err = errors.Join(err, s.Start()); err != nil {
		return err
	}
	if err := waitProtected(); err != nil {
		return err
	}
	fmt.Println("\n  Pronto. Esta e a rede de casa agora.")
	return nil
}

func install() error {
	if s, err := openService(); err == nil {
		defer s.Close()
		return upgrade(s)
	}
	if err := os.MkdirAll(home(), 0o755); err != nil {
		return err
	}
	st, err := loadState()
	if err != nil {
		return err
	}

	fmt.Println("\n  [1/4] Procurando o LUMEN na sua rede...")
	if st.Hub, st.Catholic, err = pairHub(st.Hub); err != nil {
		return err
	}

	fmt.Println("  [2/4] Baixando as listas (pode levar 1 minuto)...")
	e := core.New(filepath.Join(home(), "listas"))
	if st.Hub != nil {
		e.SetHub(st.Hub.IP, st.Hub.Key)
	}
	if err := e.Update(context.Background()); err != nil {
		fmt.Println("        Aviso:", err)
	}
	n, _ := e.Counts()
	if n == 0 {
		return errors.New("nenhuma lista baixou. Nada foi alterado no Windows")
	}
	fmt.Println("        Sites adultos na lista:", n)

	fmt.Println("  [3/4] Testando o filtro antes de ligar...")
	stop, addr, err := listenLocal(e)
	if err != nil {
		return fmt.Errorf("%w. Nada foi alterado no Windows", err)
	}
	err = selfTest(addr)
	stop()
	if err != nil {
		return fmt.Errorf("%w. Nada foi alterado no Windows", err)
	}

	fmt.Println("  [4/4] Ligando a protecao...")
	if err := st.save(); err != nil {
		return err
	}
	exe := filepath.Join(home(), "lumen.exe")
	if err := copySelf(exe); err != nil {
		return err
	}
	if err := writeHelp(st.Catholic); err != nil {
		return err
	}
	if err = startService(exe); err == nil {
		err = waitProtected()
	}
	if err != nil {
		fmt.Println("        Nao funcionou, desfazendo...")
		return errors.Join(err, uninstall())
	}
	fmt.Println("\n  Pronto. Este computador esta protegido, em casa e fora dela.")
	fmt.Println("  Feche e abra o navegador para valer em todas as abas.")
	return nil
}

// upgrade swaps the program and keeps everything else: lists, pairing and what
// there is to restore. The old program comes back if the new one fails.
func upgrade(s *mgr.Service) error {
	st, err := loadState()
	if err != nil {
		return err
	}
	fmt.Println("\n  O LUMEN ja esta instalado. Atualizando...")
	var h *Hub
	catholic := false
	if st.Hub == nil || !st.Hub.Key.Valid() {
		fmt.Println("        Falta ligar este computador ao LUMEN de casa com um codigo.")
		if h, catholic, err = pairHub(nil); err != nil {
			fmt.Println("        Aviso:", err)
		}
		if h == nil {
			fmt.Println("        Seguindo sem o LUMEN de casa. A protecao continua ligada pela internet.")
			fmt.Println("        Para ligar depois, use a opcao 4.")
		}
	}
	exe := filepath.Join(home(), "lumen.exe")
	if err := stopService(s); err != nil {
		return err
	}
	if h != nil {
		if st, err = loadState(); err != nil {
			return errors.Join(err, s.Start())
		}
		st.Hub, st.Catholic = h, catholic
	}
	if err := st.save(); err != nil { // also takes the file away from other users
		return errors.Join(err, s.Start())
	}
	if err := os.Rename(exe, exe+".antigo"); err != nil {
		return errors.Join(err, s.Start())
	}
	err = copySelf(exe)
	if err == nil {
		err = writeHelp(st.Catholic)
	}
	if err == nil {
		// Lists that look old are downloaded in a minute: a new version may bring new addresses.
		old := time.Now().Add(-48 * time.Hour)
		_ = os.Chtimes(filepath.Join(home(), "listas", "adulto.bin"), old, old)
		if err = s.Start(); err == nil {
			err = waitProtected()
		}
	}
	if err != nil {
		fmt.Println("        Nao funcionou, voltando para a versao anterior...")
		_ = stopService(s)
		_ = os.Remove(exe)
		return errors.Join(err, os.Rename(exe+".antigo", exe), s.Start())
	}
	_ = os.Remove(exe + ".antigo")
	fmt.Println("\n  Pronto, atualizado para a versao", version+".")
	return nil
}

func stopService(s *mgr.Service) error {
	_, _ = s.Control(svc.Stop)
	for range 30 {
		if q, err := s.Query(); err != nil || q.State == svc.Stopped {
			return err
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("o servico LUMEN nao parou")
}

func selfTest(addr string) error {
	try := func(name string) (blocked bool, err error) {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		r, _, err := (&dns.Client{Timeout: 10 * time.Second}).Exchange(m, net.JoinHostPort(addr, "53"))
		if err != nil {
			return false, err
		}
		if r.Rcode != dns.RcodeSuccess {
			return false, fmt.Errorf("%s respondeu %s", name, dns.RcodeToString[r.Rcode])
		}
		for _, rr := range r.Answer {
			if a, ok := rr.(*dns.A); ok {
				return a.A.IsUnspecified(), nil
			}
		}
		return false, fmt.Errorf("%s sem resposta", name)
	}
	if b, err := try("wikipedia.org."); err != nil || b {
		return fmt.Errorf("um site comum nao abriu (%v)", err)
	}
	if b, err := try(core.SelfTest + "pornhub.com."); err != nil || !b {
		return fmt.Errorf("um site adulto nao foi bloqueado (%v)", err)
	}
	return nil
}

// waitProtected asks Windows itself, not our server, for a blocked name.
func waitProtected() error {
	var err error
	for range 20 {
		time.Sleep(2 * time.Second)
		if err = windowsBlocks(); err == nil {
			return nil
		}
	}
	return err
}

func windowsBlocks() error {
	as, err := adapters()
	if err != nil {
		return err
	}
	pid, err := servicePID()
	if err != nil {
		return err
	}
	addr := ""
	for _, a := range as {
		if a.vpn { // some VPN clients insist on their DNS; the closed port 53 covers those
			continue
		}
		for _, d := range a.dns4 {
			if err := ours(d, pid); err != nil {
				return err
			}
			addr = d
		}
		for _, d := range a.dns6 {
			if !net.ParseIP(d).IsLoopback() { // the firewall closes port 53 to the rest
				continue
			}
			if err := ours(d, pid); err != nil {
				return err
			}
		}
	}
	if addr == "" {
		return errors.New("nenhuma rede ativa")
	}
	return selfTest(addr)
}

// ours checks that the program answering at ip is our service. A right answer
// alone proves nothing: whoever took the port can copy it.
func ours(ip string, pid uint32) error {
	x := net.ParseIP(ip)
	if ip == nowhere4 {
		return errors.New("outro programa ocupa a porta 53. A internet fica parada ate ele fechar, para nao ficar sem filtro")
	}
	if !x.IsLoopback() {
		return fmt.Errorf("um adaptador de rede ainda usa o DNS %s", ip)
	}
	own, err := udpOwners(x, 53)
	if err != nil {
		return err
	}
	if len(own) != 1 || own[0] != pid {
		return fmt.Errorf("outro programa responde o DNS em %s (processos %v)", ip, own)
	}
	return nil
}

// servicePID is the process of our service, or an error if it is not running.
func servicePID() (uint32, error) {
	s, err := openService()
	if err != nil {
		return 0, err
	}
	defer s.Close()
	q, err := s.Query()
	if err != nil {
		return 0, err
	}
	if q.State != svc.Running || q.ProcessId == 0 {
		return 0, errors.New("o servico LUMEN nao esta rodando")
	}
	return q.ProcessId, nil
}

// The installer copies itself. It keeps its own file open from the first moment,
// so nobody can put another program in that place while it works.
var (
	self    *os.File
	selfErr error
)

func holdSelf() (*os.File, error) {
	me, err := os.Executable()
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(me)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: me, Err: err}
	}
	return os.NewFile(uintptr(h), me), nil
}

func copySelf(to string) error {
	if self == nil {
		return errors.Join(errors.New("nao consegui ler o proprio instalador"), selfErr)
	}
	if _, err := self.Seek(0, io.SeekStart); err != nil {
		return err
	}
	out, err := os.Create(to)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, self)
	return errors.Join(err, out.Close())
}

func openService() (*mgr.Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	defer m.Disconnect()
	return m.OpenService(svcName)
}

func startService(exe string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.CreateService(svcName, exe, mgr.Config{
		DisplayName: "LUMEN", Description: "Filtro LUMEN: bloqueia pornografia neste computador.",
		StartType: mgr.StartAutomatic,
	})
	if err != nil {
		return err
	}
	defer s.Close()
	again := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: time.Second}
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{again, again, again}, 60); err != nil {
		return err
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return err
	}
	return s.Start()
}

func status() error {
	s, err := openService()
	if err != nil {
		fmt.Println("\n  O LUMEN nao esta instalado neste computador.")
		return nil
	}
	q, err := s.Query()
	s.Close()
	if err != nil {
		return err
	}
	if q.State != svc.Running {
		return errors.New("o LUMEN esta instalado, mas parado")
	}
	if err := windowsBlocks(); err != nil {
		return err
	}
	fmt.Println("\n  Protegendo: site comum abre, site adulto bloqueado.")
	if !portsClosed() {
		fmt.Println("  Aviso: as regras de firewall nao estao completas. Veja", filepath.Join(home(), "lumen.log"))
	}
	st, err := loadState()
	if err != nil {
		return err
	}
	as, err := adapters()
	if err != nil {
		return err
	}
	ip, _ := locateHub(context.Background(), st, as)
	switch {
	case ip != "":
		fmt.Println("  LUMEN de casa: ligado em", ip+", com conversa criptografada.")
	case st.Hub == nil || !st.Hub.Key.Valid():
		fmt.Println("  LUMEN de casa: ainda nao ligado a este computador. Use a opcao 4.")
	case !slices.Contains(routers(as), st.Hub.Net):
		fmt.Println("  Esta rede nao e a de casa: usando o filtro de rua.")
		fmt.Println("  Trocou de roteador ou de casa? Use a opcao 4.")
	default:
		fmt.Println("  LUMEN de casa: nao respondeu, usando o filtro de rua.")
	}
	return nil
}

func uninstall() error {
	st, err := loadState()
	if err != nil {
		return err
	}
	if s, err := openService(); err == nil {
		_ = stopService(s)
		err = s.Delete()
		s.Close()
		if err != nil {
			return err
		}
	}
	// The service may have saved more to restore while it was stopping.
	if st, err = loadState(); err != nil {
		return err
	}
	openPorts()
	if err := errors.Join(unpinDNS(st), unlockBrowsers(st)); err != nil {
		return fmt.Errorf("nem tudo voltou ao normal, rode a opcao 3 de novo: %w", err)
	}
	for range 10 {
		if err = os.RemoveAll(home()); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	fmt.Println("\n  LUMEN removido. O DNS e os navegadores voltaram ao que eram.")
	if err != nil {
		fmt.Println("  Sobrou a pasta", home(), "que voce pode apagar.")
	}
	return nil
}
