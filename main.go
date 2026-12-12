package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const version = "2.0.0"

type Config struct {
	LocalPublicIP  string `json:"local_public_ip"`
	RemotePublicIP string `json:"remote_public_ip"`
	LocalSubnet    string `json:"local_subnet"`
	RemoteSubnet   string `json:"remote_subnet"`
	ConnectionName string `json:"connection_name"`
	IKE            string `json:"ike"`
	ESP            string `json:"esp"`
	Auto           string `json:"auto"`
	OutputDir      string `json:"output_dir"`
	RestartIPsec   bool   `json:"restart_ipsec"`
	DryRun         bool   `json:"dry_run"`
	SkipBackup     bool   `json:"skip_backup"`
	MinPSKLength   int    `json:"min_psk_length"`
}

type Result struct {
	OK        bool              `json:"ok"`
	Version   string            `json:"version"`
	DryRun    bool              `json:"dry_run"`
	Config    Config            `json:"config"`
	Files     []string          `json:"files"`
	Backups   map[string]string `json:"backups,omitempty"`
	Restarted bool              `json:"restarted"`
}

type target struct {
	path         string
	data         []byte
	mode         os.FileMode
	previous     []byte
	previousMode os.FileMode
	existed      bool
	backup       string
}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// Separate allowlists deliberately restrict the generator to known proposal forms.
var ikeProposals = map[string]bool{
	"aes256-sha2_256;modp2048": true,
	"aes256-sha2_384;modp3072": true,
	"aes128-sha2_256;modp2048": true,
	"aes256-sha2_256":          true,
}
var espProposals = map[string]bool{
	"aes_gcm256":               true,
	"aes_gcm128":               true,
	"aes256-sha2_256":          true,
	"aes128-sha2_256":          true,
	"aes256-sha2_256;modp2048": true,
}

func checkProposal(value string, allowed map[string]bool) error {
	if !allowed[value] {
		return errors.New("unsupported algorithm proposal")
	}
	return nil
}

func overlap(a, b netip.Prefix) bool {
	return a.Contains(b.Addr()) || b.Contains(a.Addr())
}

func validate(cfg Config) error {
	local, err := netip.ParseAddr(cfg.LocalPublicIP)
	if err != nil || local.Is4In6() || local.Zone() != "" || local.IsLoopback() || local.IsLinkLocalUnicast() || local.IsUnspecified() || local.IsMulticast() {
		return errors.New("local-public-ip must be a usable IP address")
	}
	remote, err := netip.ParseAddr(cfg.RemotePublicIP)
	if err != nil || remote.Is4In6() || remote.Zone() != "" || remote.IsLoopback() || remote.IsLinkLocalUnicast() || remote.IsUnspecified() || remote.IsMulticast() {
		return errors.New("remote-public-ip must be a usable IP address")
	}
	if local.BitLen() != remote.BitLen() {
		return errors.New("endpoint address families must match")
	}
	if local == remote {
		return errors.New("local and remote public IP addresses must differ")
	}
	for _, s := range []string{cfg.LocalSubnet, cfg.RemoteSubnet} {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Is4In6() || p.Bits() == 0 || p.Masked() != p {
			return fmt.Errorf("subnet must be a canonical non-default CIDR: %q", s)
		}
	}
	left, _ := netip.ParsePrefix(cfg.LocalSubnet)
	right, _ := netip.ParsePrefix(cfg.RemoteSubnet)
	if left.Addr().BitLen() != right.Addr().BitLen() {
		return errors.New("subnet address families must match")
	}
	if overlap(left, right) {
		return errors.New("local and remote subnets overlap")
	}
	if !namePattern.MatchString(cfg.ConnectionName) || cfg.ConnectionName == "." || cfg.ConnectionName == ".." {
		return errors.New("connection-name must contain 1-64 letters, digits, dots, underscores or hyphens, starting with a letter or digit")
	}
	if err := checkProposal(cfg.IKE, ikeProposals); err != nil {
		return fmt.Errorf("IKE: %w", err)
	}
	if err := checkProposal(cfg.ESP, espProposals); err != nil {
		return fmt.Errorf("ESP: %w", err)
	}
	switch cfg.Auto {
	case "add", "start", "route", "ignore":
	default:
		return errors.New("auto must be add, start, route or ignore")
	}
	if cfg.MinPSKLength > 8192 {
		return errors.New("minimum PSK length exceeds input limit")
	}
	if cfg.MinPSKLength < 32 {
		return errors.New("min-psk-length must be at least 32")
	}
	if cfg.OutputDir == "" {
		return errors.New("output-dir cannot be empty")
	}
	return nil
}

func readPSK(path string, fromStdin bool, minLength int) (string, error) {
	if path != "" && fromStdin {
		return "", errors.New("choose either --psk-file or --psk-stdin")
	}
	if path == "" && !fromStdin {
		return "", errors.New("provide --psk-file or --psk-stdin")
	}
	var data []byte
	var err error
	if fromStdin {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, 8193))
	} else {
		f, openErr := openRegular(path)
		if openErr != nil {
			return "", openErr
		}
		defer f.Close()
		info, statErr := f.Stat()
		if statErr != nil {
			return "", statErr
		}
		if info.Mode().Perm()&0077 != 0 {
			return "", errors.New("PSK file must be private (0600)")
		}
		data, err = io.ReadAll(io.LimitReader(f, 8193))
	}
	if err != nil {
		return "", err
	}
	if len(data) > 8192 {
		return "", errors.New("PSK input is too large")
	}
	value := strings.TrimSuffix(string(data), "\n")
	value = strings.TrimSuffix(value, "\r")
	if len(value) < minLength {
		return "", fmt.Errorf("PSK must contain at least %d bytes", minLength)
	}
	if !safeSecret(value) {
		return "", errors.New("PSK must contain printable ASCII without quotes or backslashes")
	}
	return value, nil
}

func quoteSecret(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

func render(cfg Config, psk string) (string, string) {
	conf := fmt.Sprintf("conn %s\n    type=tunnel\n    authby=secret\n    ikev2=insist\n    ike=%s\n    esp=%s\n    left=%s\n    leftsubnet=%s\n    right=%s\n    rightsubnet=%s\n    auto=%s\n", cfg.ConnectionName, cfg.IKE, cfg.ESP, cfg.LocalPublicIP, cfg.LocalSubnet, cfg.RemotePublicIP, cfg.RemoteSubnet, cfg.Auto)
	secrets := fmt.Sprintf("%s %s : PSK %s\n", cfg.LocalPublicIP, cfg.RemotePublicIP, quoteSecret(psk))
	return conf, secrets
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ipsecgen-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func inspectTarget(t *target) error {
	f, err := openRegular(t.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink: %s", t.path)
	}
	t.previousMode = info.Mode().Perm()
	t.previous, err = io.ReadAll(io.LimitReader(f, 1048577))
	if len(t.previous) > 1048576 {
		return errors.New("existing target exceeds 1 MiB")
	}
	if err != nil {
		return err
	}
	t.existed = true
	return nil
}

func uniqueBackupPath(path string) (string, error) {
	for i := 0; i < 8; i++ {
		random := make([]byte, 6)
		if _, err := rand.Read(random); err != nil {
			return "", err
		}
		candidate := fmt.Sprintf("%s.backup.%s.%x", path, time.Now().UTC().Format("20060102T150405"), random)
		if _, err := os.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", errors.New("could not allocate unique backup path")
}

func makeBackup(t *target) error {
	if !t.existed {
		return nil
	}
	path, err := uniqueBackupPath(t.path)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(t.previous); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	t.backup = path
	return syncDir(filepath.Dir(path))
}

func rollback(targets []target, written int) error {
	var failures []string
	for i := written - 1; i >= 0; i-- {
		t := targets[i]
		var err error
		if t.existed {
			err = writeAtomic(t.path, t.previous, t.previousMode)
		} else {
			err = os.Remove(t.path)
			if errors.Is(err, os.ErrNotExist) {
				err = nil
			}
		}
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", t.path, err))
		}
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}

func install(targets []target, backups bool) (map[string]string, error) {
	result := map[string]string{}
	for i := range targets {
		if err := inspectTarget(&targets[i]); err != nil {
			return nil, err
		}
	}
	if backups {
		for i := range targets {
			if err := makeBackup(&targets[i]); err != nil {
				return nil, err
			}
			if targets[i].backup != "" {
				result[targets[i].path] = targets[i].backup
			}
		}
	}
	for i := range targets {
		if err := writeAtomic(targets[i].path, targets[i].data, targets[i].mode); err != nil {
			rollbackErr := rollback(targets, i+1)
			if rollbackErr != nil {
				return result, fmt.Errorf("write failed: %w; rollback failed: %v", err, rollbackErr)
			}
			return result, fmt.Errorf("write failed and previous state restored: %w", err)
		}
	}
	return result, nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "doctor":
			return doctor()
		case "self-test":
			return selfTest()
		case "generate-psk":
			return generatePSK(os.Args[2:])
		case "generate":
			os.Args = append(os.Args[:1], os.Args[2:]...)
		case "validate":
			os.Args = append([]string{os.Args[0], "--dry-run"}, os.Args[2:]...)
		}
	}

	local := flag.String("local-public-ip", "", "Local IP endpoint")
	remote := flag.String("remote-public-ip", "", "Remote IP endpoint")
	localSubnet := flag.String("local-subnet", "", "Local CIDR")
	remoteSubnet := flag.String("remote-subnet", "", "Remote CIDR")
	name := flag.String("connection-name", "tunnel", "Connection name")
	ike := flag.String("ike", "aes256-sha2_256;modp2048", "Libreswan IKE proposal")
	esp := flag.String("esp", "aes256-sha2_256", "Libreswan ESP proposal")
	auto := flag.String("auto", "add", "Connection startup behavior")
	outputDir := flag.String("output-dir", ".", "Destination directory")
	pskFile := flag.String("psk-file", "", "Read PSK from protected file")
	pskStdin := flag.Bool("psk-stdin", false, "Read PSK from standard input")
	minPSK := flag.Int("min-psk-length", 32, "Minimum PSK length in bytes")
	dryRun := flag.Bool("dry-run", false, "Validate and show paths without writing")
	skipBackup := flag.Bool("skip-backup", false, "Do not create backups")
	overwrite := flag.Bool("overwrite", false, "Replace existing connection fragments")
	noColor := flag.Bool("no-color", false, "Disable ANSI decoration")
	restart := flag.Bool("restart-ipsec", false, "Restart the ipsec service")
	printJSON := flag.Bool("print-json", false, "Print JSON summary")
	showVersion := flag.Bool("version", false, "Print version")
	flag.Parse()
	if flag.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if *showVersion {
		fmt.Println("ipsecgen", version)
		return nil
	}
	cfg := Config{
		LocalPublicIP: strings.TrimSpace(*local), RemotePublicIP: strings.TrimSpace(*remote),
		LocalSubnet: strings.TrimSpace(*localSubnet), RemoteSubnet: strings.TrimSpace(*remoteSubnet),
		ConnectionName: strings.TrimSpace(*name), IKE: strings.TrimSpace(*ike), ESP: strings.TrimSpace(*esp),
		Auto: strings.TrimSpace(*auto), OutputDir: *outputDir, RestartIPsec: *restart,
		DryRun: *dryRun, SkipBackup: *skipBackup, MinPSKLength: *minPSK,
	}
	if err := validate(cfg); err != nil {
		return err
	}
	if cfg.RestartIPsec {
		return errors.New("automatic service restart removed; deploy and verify manually")
	}
	psk, err := readPSK(*pskFile, *pskStdin, cfg.MinPSKLength)
	if err != nil {
		return err
	}
	dir, err := filepath.Abs(cfg.OutputDir)
	if err != nil {
		return err
	}
	cfg.OutputDir = dir
	confPath := filepath.Join(dir, cfg.ConnectionName+".conf")
	secretsPath := filepath.Join(dir, cfg.ConnectionName+".secrets")
	result := Result{OK: true, Version: version, DryRun: cfg.DryRun, Config: cfg, Files: []string{confPath, secretsPath}}
	{
		info, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("output directory must already exist: %w", err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("output directory must be a real directory")
		}
		if err := trustedDirectory(dir); err != nil {
			return err
		}
		var lock *os.File
		if !cfg.DryRun {
			lock, err = lockDirectory(dir)
			if err != nil {
				return err
			}
			defer lock.Close()
		}
		conf, secrets := render(cfg, psk)
		targets := []target{{path: confPath, data: []byte(conf), mode: 0644}, {path: secretsPath, data: []byte(secrets), mode: 0600}}
		for i := range targets {
			if err := inspectTarget(&targets[i]); err != nil {
				return err
			}
			if targets[i].existed && !*overwrite {
				return errors.New("target exists; use --overwrite explicitly")
			}
		}
		if !cfg.DryRun {
			backups, err := install(targets, !cfg.SkipBackup)
			if err != nil {
				return err
			}
			result.Backups = backups
		}
	}
	if *printJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	}
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	renderBanner(out, cfg, !*noColor && terminalOutput())
	if cfg.DryRun {
		fmt.Fprintln(out, "Dry run: configuration validated; no files written")
	} else {
		fmt.Fprintln(out, "Generated Libreswan configuration")
	}
	for _, path := range result.Files {
		fmt.Fprintln(out, path)
	}
	for path, backup := range result.Backups {
		fmt.Fprintf(out, "Backup: %s -> %s\n", path, backup)
	}
	if result.Restarted {
		fmt.Fprintln(out, "IPsec service restarted")
	}
	return nil
}

// openRegular rejects symlinks and special files before reading any content.
func openRegular(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("expected regular file")
	}
	return f, nil
}

// Require trusted directory ownership and reject writable or symlink ancestors.
// This is a conservative policy, not descriptor-relative confinement.
func trustedDirectory(path string) error {
	for {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || info.Mode().Perm()&0022 != 0 || (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) {
			return fmt.Errorf("untrusted directory: %s", path)
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil
		}
		path = parent
	}
}

func lockDirectory(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another generation is active")
	}
	return f, nil
}

func safeSecret(value string) bool {
	for _, c := range []byte(value) {
		if c < 33 || c > 126 || c == 34 || c == 92 {
			return false
		}
	}
	return true
}

func generatePSK(args []string) error {
	flags := flag.NewFlagSet("generate-psk", flag.ContinueOnError)
	output := flags.String("output", "", "Private output file (must not exist)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *output == "" || flags.NArg() != 0 {
		return errors.New("provide --output FILE")
	}
	random := make([]byte, 48)
	if _, err := rand.Read(random); err != nil {
		return err
	}
	f, err := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(base64.RawStdEncoding.EncodeToString(random) + "\n")
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(*output)
		return err
	}
	fmt.Println("Generated private PSK file (384 random bits)")
	return nil
}

func terminalOutput() bool {
	info, err := os.Stdout.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
}

func renderBanner(w io.Writer, cfg Config, color bool) {
	blue, reset := "", ""
	if color {
		blue = "\x1b[38;5;117m"
		reset = "\x1b[0m"
	}
	fmt.Fprintf(w, "%s╔══════════════════════════════════════════════╗\n║  ◈ IPSEC GEN  /  LUNAR TUNNEL ENGINE         ║\n╚══════════════════════════════════════════════╝%s\n", blue, reset)
	fmt.Fprintf(w, "  LOCAL   %s  [%s]\n  REMOTE  %s  [%s]\n", cfg.LocalPublicIP, cfg.LocalSubnet, cfg.RemotePublicIP, cfg.RemoteSubnet)
	fmt.Fprintf(w, "  IKE     %s\n  ESP     %s\n  POLICY  %s / IKEv2\n", cfg.IKE, cfg.ESP, cfg.Auto)
	fmt.Fprintln(w, "  ◇ Secret material: REDACTED\n  ◇ Service changes: DISABLED\n  ──────────────────────────────────────────────")
}

func doctor() error {
	fmt.Println("IPsec Gen", version, "— read-only diagnostics")
	for _, name := range []string{"ipsec", "systemctl", "restorecon", "ip"} {
		path, err := exec.LookPath(name)
		if err != nil {
			fmt.Printf("  %-15s unavailable\n", name)
		} else {
			fmt.Printf("  %-15s %s\n", name, path)
		}
	}
	for _, path := range []string{"/proc/net/xfrm_stat", "/sys/fs/selinux/enforce"} {
		_, err := os.Stat(path)
		fmt.Printf("  %-30s available=%t\n", path, err == nil)
	}
	return nil
}

func selfTest() error {
	cfg := Config{LocalPublicIP: "192.0.2.10", RemotePublicIP: "198.51.100.10", LocalSubnet: "10.10.0.0/24", RemoteSubnet: "10.20.0.0/24", ConnectionName: "lab", IKE: "aes256-sha2_256;modp2048", ESP: "aes_gcm256", Auto: "add", OutputDir: ".", MinPSKLength: 32}
	bad := cfg
	bad.RemoteSubnet = "10.10.0.128/25"
	ipv6 := cfg
	ipv6.LocalPublicIP = "2001:db8::1"
	ipv6.RemotePublicIP = "2001:db8::2"
	ipv6.LocalSubnet = "fd00:1::/64"
	ipv6.RemoteSubnet = "fd00:2::/64"
	conf, secret := render(cfg, strings.Repeat("A", 32))
	tests := []struct {
		name string
		pass bool
	}{
		{"IPv4 configuration", validate(cfg) == nil},
		{"IPv6 configuration", validate(ipv6) == nil},
		{"overlapping networks rejected", validate(bad) != nil},
		{"IKE group accepted", checkProposal(cfg.IKE, ikeProposals) == nil},
		{"ESP proposal rejected as IKE", checkProposal("aes_gcm256", ikeProposals) != nil},
		{"secret newline rejected", !safeSecret("abc\n")},
		{"secret quote rejected", !safeSecret("abc\"")},
		{"configuration fragment", strings.HasPrefix(conf, "conn lab\n")},
		{"secret separated", !strings.Contains(conf, strings.Repeat("A", 32)) && strings.Contains(secret, strings.Repeat("A", 32))},
	}
	dir, err := os.MkdirTemp("", "ipsec-gen-test-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "test")
	err = writeAtomic(path, []byte("old"), 0600)
	tests = append(tests, struct {
		name string
		pass bool
	}{"atomic write", err == nil})
	data, err := os.ReadFile(path)
	tests = append(tests, struct {
		name string
		pass bool
	}{"file contents", err == nil && bytes.Equal(data, []byte("old"))})
	link := filepath.Join(dir, "link")
	_ = os.Symlink(path, link)
	f, err := openRegular(link)
	if f != nil {
		f.Close()
	}
	tests = append(tests, struct {
		name string
		pass bool
	}{"symlink rejected", err != nil})
	failed := 0
	for _, test := range tests {
		status := "PASS"
		if !test.pass {
			status = "FAIL"
			failed++
		}
		fmt.Printf("%s  %s\n", status, test.name)
	}
	fmt.Printf("%d/%d passed\n", len(tests)-failed, len(tests))
	if failed > 0 {
		return errors.New("regression failures")
	}
	return nil
}
