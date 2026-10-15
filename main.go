package main

import (
	"bufio"
	"context"
	"crypto/rand"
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
	"time"
)

const version = "1.2.0"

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
var proposalPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+(?:-[a-zA-Z0-9_-]+)*$`)

func checkProposal(value string) error {
	if !proposalPattern.MatchString(value) || strings.ContainsAny(value, "\r\n\t") {
		return fmt.Errorf("invalid algorithm proposal: %q", value)
	}
	parts := strings.Split(value, ",")
	if len(parts) != 1 {
		return errors.New("multiple proposals are not supported")
	}
	allowed := map[string]bool{
		"aes256-sha2_256":          true,
		"aes256-sha2_384":          true,
		"aes256-sha2_512":          true,
		"aes128-sha2_256":          true,
		"aes_gcm256":               true,
		"aes_gcm128":               true,
		"aes256-sha2_256;modp2048": true,
	}
	if !allowed[value] {
		return fmt.Errorf("unsupported proposal %q; supported: aes256-sha2_256, aes256-sha2_384, aes256-sha2_512, aes128-sha2_256, aes_gcm256, aes_gcm128", value)
	}
	return nil
}

func validate(cfg Config) error {
	local, err := netip.ParseAddr(cfg.LocalPublicIP)
	if err != nil || !local.Is4() || local.IsUnspecified() || local.IsMulticast() {
		return errors.New("local-public-ip must be a usable IPv4 address")
	}
	remote, err := netip.ParseAddr(cfg.RemotePublicIP)
	if err != nil || !remote.Is4() || remote.IsUnspecified() || remote.IsMulticast() {
		return errors.New("remote-public-ip must be a usable IPv4 address")
	}
	if local == remote {
		return errors.New("local and remote public IP addresses must differ")
	}
	for _, s := range []string{cfg.LocalSubnet, cfg.RemoteSubnet} {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() || p.Masked() != p {
			return fmt.Errorf("subnet must be a canonical IPv4 CIDR: %q", s)
		}
	}
	if !namePattern.MatchString(cfg.ConnectionName) || cfg.ConnectionName == "." || cfg.ConnectionName == ".." {
		return errors.New("connection-name must contain 1-64 letters, digits, dots, underscores or hyphens, starting with a letter or digit")
	}
	if err := checkProposal(cfg.IKE); err != nil {
		return fmt.Errorf("IKE: %w", err)
	}
	if err := checkProposal(cfg.ESP); err != nil {
		return fmt.Errorf("ESP: %w", err)
	}
	switch cfg.Auto {
	case "add", "start", "route", "ignore":
	default:
		return errors.New("auto must be add, start, route or ignore")
	}
	if cfg.MinPSKLength < 16 {
		return errors.New("min-psk-length must be at least 16")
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
		info, statErr := os.Lstat(path)
		if statErr != nil {
			return "", statErr
		}
		if !info.Mode().IsRegular() {
			return "", errors.New("PSK file must be a regular file, not a symlink")
		}
		if info.Mode().Perm()&0077 != 0 {
			return "", errors.New("PSK file must not be readable by group or others; use chmod 600")
		}
		if info.Size() > 8192 {
			return "", errors.New("PSK file is too large")
		}
		data, err = os.ReadFile(path)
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
	if strings.ContainsAny(value, "\r\n\x00") {
		return "", errors.New("PSK cannot contain line breaks or NUL bytes")
	}
	return value, nil
}

func quoteSecret(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

func render(cfg Config, psk string) (string, string) {
	conf := fmt.Sprintf("config setup\n    protostack=netkey\n\nconn %s\n    type=tunnel\n    authby=secret\n    keyexchange=ikev2\n    ike=%s\n    esp=%s\n    left=%s\n    leftsubnet=%s\n    right=%s\n    rightsubnet=%s\n    auto=%s\n", cfg.ConnectionName, cfg.IKE, cfg.ESP, cfg.LocalPublicIP, cfg.LocalSubnet, cfg.RemotePublicIP, cfg.RemoteSubnet, cfg.Auto)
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
	info, err := os.Lstat(t.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular target: %s", t.path)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink: %s", t.path)
	}
	t.previousMode = info.Mode().Perm()
	t.previous, err = os.ReadFile(t.path)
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

func restartIPsec() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemctl", "restart", "ipsec")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return fmt.Errorf("ipsec restart timed out: %w", ctx.Err())
	}
	if err != nil {
		return fmt.Errorf("ipsec restart failed: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	local := flag.String("local-public-ip", "", "Local IPv4 endpoint")
	remote := flag.String("remote-public-ip", "", "Remote IPv4 endpoint")
	localSubnet := flag.String("local-subnet", "", "Local IPv4 CIDR")
	remoteSubnet := flag.String("remote-subnet", "", "Remote IPv4 CIDR")
	name := flag.String("connection-name", "tunnel", "Connection name")
	ike := flag.String("ike", "aes256-sha2_256", "Libreswan IKE proposal")
	esp := flag.String("esp", "aes256-sha2_256", "Libreswan ESP proposal")
	auto := flag.String("auto", "add", "Connection startup behavior")
	outputDir := flag.String("output-dir", ".", "Destination directory")
	pskFile := flag.String("psk-file", "", "Read PSK from protected file")
	pskStdin := flag.Bool("psk-stdin", false, "Read PSK from standard input")
	minPSK := flag.Int("min-psk-length", 32, "Minimum PSK length in bytes")
	dryRun := flag.Bool("dry-run", false, "Validate and show paths without writing")
	skipBackup := flag.Bool("skip-backup", false, "Do not create backups")
	restart := flag.Bool("restart-ipsec", false, "Restart the ipsec service")
	printJSON := flag.Bool("print-json", false, "Print JSON summary")
	showVersion := flag.Bool("version", false, "Print version")
	flag.Parse()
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
	if cfg.DryRun && cfg.RestartIPsec {
		return errors.New("--dry-run cannot be combined with --restart-ipsec")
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
	confPath := filepath.Join(dir, "ipsec.conf")
	secretsPath := filepath.Join(dir, "ipsec.secrets")
	result := Result{OK: true, Version: version, DryRun: cfg.DryRun, Config: cfg, Files: []string{confPath, secretsPath}}
	if !cfg.DryRun {
		info, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("output directory must already exist: %w", err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("output directory must be a real directory")
		}
		conf, secrets := render(cfg, psk)
		targets := []target{{path: confPath, data: []byte(conf), mode: 0644}, {path: secretsPath, data: []byte(secrets), mode: 0600}}
		backups, err := install(targets, !cfg.SkipBackup)
		if err != nil {
			return err
		}
		result.Backups = backups
		if cfg.RestartIPsec {
			if err := restartIPsec(); err != nil {
				return err
			}
			result.Restarted = true
		}
	}
	if *printJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	}
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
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
