package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultEndpoint   = "https://fabric.riodvr.com/fabric-communications/fabricair/node/check-in"
	defaultStatePath  = "/etc/fabricair/node-state.json"
	defaultBundlePath = "/etc/fabricair/last-known-good-bundle.json"
	defaultSigningKey = "changeme-set-your-own-bundle-signing-key"
	agentVersion      = "fabricair-node-agent/0.2.1"
)

type Config struct {
	Endpoint        string
	StatePath       string
	BundlePath      string
	ImageVersion    string
	HardwareProfile string
	SigningKey      string
	Once            bool
	Interval        time.Duration
}

type State struct {
	FactoryID            string `json:"factory_id"`
	ClaimCode            string `json:"claim_code"`
	ActiveChecksum       string `json:"active_checksum"`
	NodeKey              string `json:"node_key,omitempty"`
	LastBundleKey        string `json:"last_bundle_key,omitempty"`
	LastCheckInAt        string `json:"last_checkin_at,omitempty"`
	LastBundleReceivedAt string `json:"last_bundle_received_at,omitempty"`
	LastError            string `json:"last_error,omitempty"`
	CreatedAt            string `json:"created_at"`
}

type CheckInRequest struct {
	FactoryID       string         `json:"factory_id"`
	ClaimCode       string         `json:"claim_code"`
	AgentVersion    string         `json:"agent_version"`
	ImageVersion    string         `json:"image_version"`
	HardwareProfile string         `json:"hardware_profile"`
	LANFingerprint  string         `json:"lan_fingerprint"`
	WANIPv4         string         `json:"wan_ipv4"`
	WANIPv6         string         `json:"wan_ipv6"`
	ActiveChecksum  string         `json:"active_checksum"`
	LastError       string         `json:"last_error"`
	Health          map[string]any `json:"health_json"`
}

type CheckInResponse struct {
	OK               bool            `json:"ok"`
	NodeKey          string          `json:"node_key"`
	ClaimState       string          `json:"claim_state"`
	ServerTime       string          `json:"server_time"`
	DesiredChecksum  string          `json:"desired_checksum"`
	PollAfterSeconds int             `json:"poll_after_seconds"`
	Message          string          `json:"message"`
	Bundle           *BundleEnvelope `json:"bundle,omitempty"`
	Error            string          `json:"error,omitempty"`
}

type BundleEnvelope struct {
	BundleKey     string `json:"bundle_key"`
	BundleVersion int    `json:"bundle_version"`
	Checksum      string `json:"checksum"`
	SignedPayload string `json:"signed_payload"`
}

type SignedPayload struct {
	Payload      map[string]any `json:"payload"`
	PayloadJSON  string         `json:"payload_json"`
	Checksum     string         `json:"checksum"`
	Signature    string         `json:"signature"`
	SignatureAlg string         `json:"signature_alg"`
}

func main() {
	cfg := parseConfig()
	if err := run(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "fabricair-node-agent: %v\n", err)
		os.Exit(1)
	}
}

func parseConfig() Config {
	cfg := Config{}
	flag.StringVar(&cfg.Endpoint, "endpoint", env("FABRICAIR_ENDPOINT", defaultEndpoint), "FabricAir check-in endpoint")
	flag.StringVar(&cfg.StatePath, "state", env("FABRICAIR_STATE_PATH", defaultStatePath), "persistent node state path")
	flag.StringVar(&cfg.BundlePath, "bundle", env("FABRICAIR_BUNDLE_PATH", defaultBundlePath), "last-known-good bundle path")
	flag.StringVar(&cfg.ImageVersion, "image-version", env("FABRICAIR_IMAGE_VERSION", "openwrt-day0-dev"), "base image version")
	flag.StringVar(&cfg.HardwareProfile, "hardware-profile", env("FABRICAIR_HARDWARE_PROFILE", "openwrt-x86"), "hardware profile label")
	flag.StringVar(&cfg.SigningKey, "signing-key", env("FABRICAIR_SIGNING_KEY", defaultSigningKey), "Day-0 HMAC signing key")
	flag.BoolVar(&cfg.Once, "once", os.Getenv("FABRICAIR_ONCE") == "1", "run one check-in and exit")
	interval := flag.Int("interval", int(envDuration("FABRICAIR_INTERVAL", 30*time.Second).Seconds()), "poll interval seconds when response omits poll_after_seconds")
	flag.Parse()
	cfg.Interval = time.Duration(max(5, *interval)) * time.Second
	return cfg
}

func run(cfg Config) error {
	state, err := loadOrCreateState(cfg.StatePath)
	if err != nil {
		return err
	}
	if !isFourDigitCode(state.ClaimCode) && strings.TrimSpace(state.ActiveChecksum) == "" {
		state.ClaimCode = randomDigits(4)
		if err := saveState(cfg.StatePath, state); err != nil {
			return err
		}
	}
	_ = writeAdoptionDisplay(state, "waiting for first check-in", "")

	for {
		pollAfter, err := checkIn(cfg, &state)
		if saveErr := saveState(cfg.StatePath, state); saveErr != nil && err == nil {
			err = saveErr
		}
		if err != nil {
			return err
		}
		if cfg.Once {
			return nil
		}
		if pollAfter <= 0 {
			pollAfter = cfg.Interval
		}
		time.Sleep(pollAfter)
	}
}

func checkIn(cfg Config, state *State) (time.Duration, error) {
	req := CheckInRequest{
		FactoryID:       state.FactoryID,
		ClaimCode:       state.ClaimCode,
		AgentVersion:    agentVersion,
		ImageVersion:    cfg.ImageVersion,
		HardwareProfile: cfg.HardwareProfile,
		LANFingerprint:  lanFingerprint(),
		WANIPv4:         firstOutboundIP("ip4:8.8.8.8:53"),
		WANIPv6:         firstOutboundIP("ip6:[2001:4860:4860::8888]:53"),
		ActiveChecksum:  state.ActiveChecksum,
		LastError:       state.LastError,
		Health:          health(),
	}

	resp, err := postCheckIn(cfg.Endpoint, req)
	if err != nil {
		return 0, err
	}
	if !resp.OK {
		if resp.Error == "" {
			resp.Error = "check-in was not accepted"
		}
		return 0, errors.New(resp.Error)
	}

	state.NodeKey = resp.NodeKey
	state.LastCheckInAt = time.Now().UTC().Format(time.RFC3339)
	if !strings.EqualFold(resp.ClaimState, "claimed") && !isFourDigitCode(state.ClaimCode) {
		state.ClaimCode = randomDigits(4)
	}
	_ = writeAdoptionDisplay(*state, resp.ClaimState, resp.Message)

	if resp.Bundle != nil {
		if err := verifyApplyAndStoreBundle(cfg, *resp.Bundle); err != nil {
			state.LastError = err.Error()
			return 0, err
		}
		state.LastError = ""
		state.ActiveChecksum = resp.Bundle.Checksum
		state.LastBundleKey = resp.Bundle.BundleKey
		state.LastBundleReceivedAt = time.Now().UTC().Format(time.RFC3339)
	}

	fmt.Printf("ok node=%s state=%s desired=%s active=%s message=%q\n",
		resp.NodeKey, resp.ClaimState, resp.DesiredChecksum, state.ActiveChecksum, resp.Message)

	if resp.PollAfterSeconds > 0 {
		return time.Duration(resp.PollAfterSeconds) * time.Second, nil
	}
	return 0, nil
}

func postCheckIn(endpoint string, req CheckInRequest) (CheckInResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return CheckInResponse{}, err
	}

	client := &http.Client{Timeout: 20 * time.Second}
	httpReq, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return CheckInResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", agentVersion)

	httpResp, err := client.Do(httpReq)
	if err != nil {
		return CheckInResponse{}, err
	}
	defer httpResp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(httpResp.Body, 2<<20))
	if err != nil {
		return CheckInResponse{}, err
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return CheckInResponse{}, fmt.Errorf("check-in HTTP %d: %s", httpResp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var resp CheckInResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return CheckInResponse{}, fmt.Errorf("check-in response was not JSON: %w", err)
	}
	return resp, nil
}

func verifyApplyAndStoreBundle(cfg Config, bundle BundleEnvelope) error {
	var signed SignedPayload
	if err := json.Unmarshal([]byte(bundle.SignedPayload), &signed); err != nil {
		return fmt.Errorf("bundle signed_payload invalid: %w", err)
	}
	if signed.SignatureAlg != "hmac-sha256" {
		return fmt.Errorf("unsupported bundle signature algorithm: %s", signed.SignatureAlg)
	}
	if signed.Checksum == "" || signed.Checksum != bundle.Checksum {
		return errors.New("bundle checksum mismatch")
	}

	payloadBytes := []byte(signed.PayloadJSON)
	if len(payloadBytes) == 0 {
		var err error
		payloadBytes, err = json.Marshal(signed.Payload)
		if err != nil {
			return fmt.Errorf("bundle payload marshal failed: %w", err)
		}
	}
	checksumBytes := sha256.Sum256(payloadBytes)
	if hex.EncodeToString(checksumBytes[:]) != signed.Checksum {
		return errors.New("bundle payload hash did not match checksum")
	}

	mac := hmac.New(sha256.New, []byte(cfg.SigningKey))
	mac.Write([]byte(signed.Checksum))
	mac.Write([]byte("|"))
	mac.Write(payloadBytes)
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(signed.Signature)) {
		return errors.New("bundle signature verification failed")
	}

	if err := applyBundlePayload(signed.Payload); err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(cfg.BundlePath), 0755); err != nil {
		return err
	}
	return os.WriteFile(cfg.BundlePath, []byte(bundle.SignedPayload+"\n"), 0600)
}

func applyBundlePayload(payload map[string]any) error {
	mode := strings.TrimSpace(fmt.Sprint(payload["mode"]))
	switch mode {
	case "", "noop":
		return nil
	case "prepare_storage":
		storage, _ := payload["storage"].(map[string]any)
		return applyPrepareStorage(storage)
	case "install_roles":
		roleInstall, _ := payload["role_install"].(map[string]any)
		return applyRoleInstall(roleInstall)
	default:
		return fmt.Errorf("unsupported bundle mode: %s", mode)
	}
}

func applyRoleInstall(roleInstall map[string]any) error {
	rolesRaw, _ := roleInstall["roles"].(map[string]any)
	if len(rolesRaw) == 0 {
		return errors.New("install_roles requires at least one role plan")
	}

	result := map[string]any{
		"checked_at": time.Now().UTC().Format(time.RFC3339),
		"ok":         true,
		"roles":      map[string]any{},
	}
	roleResults := result["roles"].(map[string]any)

	pm := detectPackageManager()
	if pm.name == "" {
		result["ok"] = false
		result["error"] = "supported package manager was not found"
		_ = writeJSONFile("/var/run/fabricair-role-install.json", result, 0644)
		return errors.New("supported package manager was not found")
	}
	result["package_manager"] = pm.name

	if out, err := exec.Command(pm.path, pm.updateArgs...).CombinedOutput(); err != nil {
		result["ok"] = false
		result["error"] = pm.name + " update failed: " + strings.TrimSpace(string(out))
		_ = writeJSONFile("/var/run/fabricair-role-install.json", result, 0644)
		return fmt.Errorf("%s update failed: %v: %s", pm.name, err, strings.TrimSpace(string(out)))
	}

	for roleKey, rawPlan := range rolesRaw {
		plan, _ := rawPlan.(map[string]any)
		roleResult := map[string]any{
			"ok":        true,
			"installed": []string{},
			"enabled":   []string{},
		}
		roleResults[roleKey] = roleResult

		packages := stringList(plan["packages"])
		if len(packages) > 0 {
			args := append([]string{}, pm.installArgs...)
			args = append(args, packages...)
			if out, err := exec.Command(pm.path, args...).CombinedOutput(); err != nil {
				roleResult["ok"] = false
				roleResult["error"] = pm.name + " install failed: " + strings.TrimSpace(string(out))
				result["ok"] = false
				continue
			}
			roleResult["installed"] = packages
		}

		uciSet := stringList(plan["uci_set"])
		for _, setting := range uciSet {
			if out, err := exec.Command("uci", "set", setting).CombinedOutput(); err != nil {
				roleResult["ok"] = false
				roleResult["error"] = "uci set failed: " + strings.TrimSpace(string(out))
				result["ok"] = false
				continue
			}
		}
		if len(uciSet) > 0 {
			if out, err := exec.Command("uci", "commit").CombinedOutput(); err != nil {
				roleResult["ok"] = false
				roleResult["error"] = "uci commit failed: " + strings.TrimSpace(string(out))
				result["ok"] = false
				continue
			}
			roleResult["uci_set"] = uciSet
		}

		if written, err := applyManagedFiles(plan["files"]); err != nil {
			roleResult["ok"] = false
			roleResult["error"] = err.Error()
			result["ok"] = false
			continue
		} else if len(written) > 0 {
			roleResult["files"] = written
		}

		if appended, err := applyAppendUnique(plan["append_unique"]); err != nil {
			roleResult["ok"] = false
			roleResult["error"] = err.Error()
			result["ok"] = false
			continue
		} else if len(appended) > 0 {
			roleResult["append_unique"] = appended
		}

		services := stringList(plan["init_services"])
		for _, service := range services {
			initPath := "/etc/init.d/" + service
			if _, err := os.Stat(initPath); err != nil {
				roleResult["ok"] = false
				roleResult["error"] = "init service not found: " + service
				result["ok"] = false
				continue
			}
			_ = exec.Command(initPath, "enable").Run()
			if out, err := exec.Command(initPath, "restart").CombinedOutput(); err != nil {
				roleResult["ok"] = false
				roleResult["error"] = "service restart failed: " + strings.TrimSpace(string(out))
				result["ok"] = false
				continue
			}
			roleResult["enabled"] = append(stringList(roleResult["enabled"]), service)
		}
		roleResult["verified"] = verifyRolePlan(plan)
	}

	if err := writeJSONFile("/var/run/fabricair-role-install.json", result, 0644); err != nil {
		return err
	}
	if ok, _ := result["ok"].(bool); !ok {
		return errors.New("one or more role installs failed")
	}
	return nil
}

type packageManager struct {
	name        string
	path        string
	updateArgs  []string
	installArgs []string
}

func detectPackageManager() packageManager {
	if path, err := exec.LookPath("apk"); err == nil && path != "" {
		return packageManager{
			name:        "apk",
			path:        path,
			updateArgs:  []string{"update"},
			installArgs: []string{"add"},
		}
	}
	if path, err := exec.LookPath("opkg"); err == nil && path != "" {
		return packageManager{
			name:        "opkg",
			path:        path,
			updateArgs:  []string{"update"},
			installArgs: []string{"install"},
		}
	}
	return packageManager{}
}

func verifyRolePlan(plan map[string]any) map[string]any {
	verify, _ := plan["verify"].(map[string]any)
	out := map[string]any{}
	commands := map[string]bool{}
	for _, command := range stringList(verify["commands"]) {
		_, err := exec.LookPath(command)
		commands[command] = err == nil
	}
	if len(commands) > 0 {
		out["commands"] = commands
	}
	ports := map[string]bool{}
	for _, port := range intList(verify["tcp_ports"]) {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 750*time.Millisecond)
		if err == nil {
			_ = conn.Close()
		}
		ports[strconv.Itoa(port)] = err == nil
	}
	if len(ports) > 0 {
		out["tcp_ports"] = ports
	}
	udpPorts := map[string]bool{}
	for _, port := range intList(verify["udp_ports"]) {
		conn, err := net.DialTimeout("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 750*time.Millisecond)
		if err == nil {
			_, _ = conn.Write([]byte("\r\n"))
			_ = conn.Close()
		}
		udpPorts[strconv.Itoa(port)] = err == nil
	}
	if len(udpPorts) > 0 {
		out["udp_ports"] = udpPorts
	}
	return out
}

func applyManagedFiles(value any) ([]string, error) {
	entries, ok := value.([]any)
	if !ok || len(entries) == 0 {
		return nil, nil
	}
	var written []string
	for _, raw := range entries {
		entry, _ := raw.(map[string]any)
		path := strings.TrimSpace(fmt.Sprint(entry["path"]))
		content := fmt.Sprint(entry["content"])
		if err := validateManagedPath(path); err != nil {
			return written, err
		}
		mode := parseFileMode(entry["mode"], 0644)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return written, err
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			return written, err
		}
		written = append(written, path)
	}
	return written, nil
}

func applyAppendUnique(value any) ([]string, error) {
	entries, ok := value.([]any)
	if !ok || len(entries) == 0 {
		return nil, nil
	}
	var appended []string
	for _, raw := range entries {
		entry, _ := raw.(map[string]any)
		path := strings.TrimSpace(fmt.Sprint(entry["path"]))
		line := strings.TrimRight(fmt.Sprint(entry["line"]), "\r\n")
		if err := validateManagedPath(path); err != nil {
			return appended, err
		}
		if line == "" || strings.ContainsAny(line, "\r\n") {
			return appended, fmt.Errorf("append_unique requires a single non-empty line for %s", path)
		}
		current, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return appended, err
		}
		found := false
		for _, existing := range strings.Split(string(current), "\n") {
			if strings.TrimSpace(existing) == strings.TrimSpace(line) {
				found = true
				break
			}
		}
		if found {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return appended, err
		}
		prefix := ""
		if len(current) > 0 && !bytes.HasSuffix(current, []byte("\n")) {
			prefix = "\n"
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return appended, err
		}
		_, writeErr := f.WriteString(prefix + line + "\n")
		closeErr := f.Close()
		if writeErr != nil {
			return appended, writeErr
		}
		if closeErr != nil {
			return appended, closeErr
		}
		appended = append(appended, path)
	}
	return appended, nil
}

func validateManagedPath(path string) error {
	if path == "" || !strings.HasPrefix(path, "/etc/asterisk/") {
		return fmt.Errorf("managed file path is outside the allowed Asterisk config directory: %s", path)
	}
	clean := filepath.Clean(path)
	if clean != path || strings.Contains(path, "/../") || strings.HasSuffix(path, "/..") {
		return fmt.Errorf("managed file path is not clean: %s", path)
	}
	return nil
}

func parseFileMode(value any, fallback os.FileMode) os.FileMode {
	text := strings.TrimSpace(fmt.Sprint(value))
	if text == "" || text == "<nil>" {
		return fallback
	}
	if n, err := strconv.ParseUint(text, 8, 32); err == nil {
		return os.FileMode(n)
	}
	return fallback
}

func stringList(value any) []string {
	var out []string
	switch typed := value.(type) {
	case []string:
		out = typed
	case []any:
		for _, item := range typed {
			text := strings.TrimSpace(fmt.Sprint(item))
			if text != "" {
				out = append(out, text)
			}
		}
	}
	return out
}

func intList(value any) []int {
	var out []int
	switch typed := value.(type) {
	case []int:
		out = typed
	case []any:
		for _, item := range typed {
			switch v := item.(type) {
			case float64:
				out = append(out, int(v))
			case int:
				out = append(out, v)
			case string:
				if n, err := strconv.Atoi(v); err == nil {
					out = append(out, n)
				}
			}
		}
	}
	return out
}

func applyPrepareStorage(storage map[string]any) error {
	action := strings.TrimSpace(fmt.Sprint(storage["action"]))
	if action == "" {
		action = "dry_run"
	}
	targetDisk := strings.TrimSpace(fmt.Sprint(storage["target_disk"]))
	if targetDisk == "" || !strings.HasPrefix(targetDisk, "/dev/") {
		return errors.New("prepare_storage requires an explicit target_disk")
	}
	if err := validateStorageTarget(targetDisk); err != nil {
		return err
	}

	result := map[string]any{
		"action":      action,
		"target_disk": targetDisk,
		"checked_at":  time.Now().UTC().Format(time.RFC3339),
	}

	switch action {
	case "dry_run":
		result["ok"] = true
		result["message"] = "storage target passed validation; no disk changes were made"
		return writeJSONFile("/var/run/fabricair-storage-prepare.json", result, 0644)
	case "apply":
		if err := prepareStoragePartition(targetDisk, storage); err != nil {
			result["ok"] = false
			result["error"] = err.Error()
			_ = writeJSONFile("/var/run/fabricair-storage-prepare.json", result, 0644)
			return err
		}
		result["ok"] = true
		result["message"] = "storage partition prepared"
		return writeJSONFile("/var/run/fabricair-storage-prepare.json", result, 0644)
	default:
		return fmt.Errorf("unsupported prepare_storage action: %s", action)
	}
}

func validateStorageTarget(targetDisk string) error {
	base := filepath.Base(targetDisk)
	if base == "" || strings.Contains(base, "/") {
		return errors.New("invalid target disk")
	}
	if !diskExists(base) {
		return fmt.Errorf("target disk not found: %s", targetDisk)
	}
	mounts, _ := os.ReadFile("/proc/mounts")
	for _, line := range strings.Split(string(mounts), "\n") {
		if strings.HasPrefix(line, targetDisk+" ") {
			return fmt.Errorf("target disk has mounted filesystem: %s", targetDisk)
		}
	}
	return nil
}

func prepareStoragePartition(targetDisk string, storage map[string]any) error {
	label := strings.TrimSpace(fmt.Sprint(storage["label"]))
	if label == "" {
		label = "fabricair-data"
	}
	mountpoint := strings.TrimSpace(fmt.Sprint(storage["mountpoint"]))
	if mountpoint == "" {
		mountpoint = "/mnt/fabricair-data"
	}

	partitionTool := firstCommand("sfdisk", "fdisk", "sgdisk", "parted")
	if partitionTool == "" {
		return errors.New("no supported partition tool is installed; cannot prepare storage")
	}
	if firstCommand("mkfs.ext4") == "" {
		return errors.New("mkfs.ext4 is not installed; cannot prepare storage")
	}

	switch filepath.Base(partitionTool) {
	case "sfdisk":
		cmd := exec.Command(partitionTool, targetDisk)
		cmd.Stdin = strings.NewReader(",+,L\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("sfdisk failed: %v: %s", err, strings.TrimSpace(string(out)))
		}
	default:
		return fmt.Errorf("partition tool %s is detected but not yet supported by the apply engine", filepath.Base(partitionTool))
	}

	_ = exec.Command("partx", "-u", targetDisk).Run()
	time.Sleep(2 * time.Second)
	partition := newestPartition(targetDisk)
	if partition == "" {
		return errors.New("storage partition was not detected after partitioning")
	}
	if out, err := exec.Command("mkfs.ext4", "-F", "-L", label, partition).CombinedOutput(); err != nil {
		return fmt.Errorf("mkfs.ext4 failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if err := os.MkdirAll(mountpoint, 0755); err != nil {
		return err
	}
	if out, err := exec.Command("mount", "-t", "ext4", "-o", "rw,noatime", partition, mountpoint).CombinedOutput(); err != nil {
		return fmt.Errorf("mount failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	_ = exec.Command("/usr/sbin/fabricair-storage-discover").Run()
	return nil
}

func firstCommand(names ...string) string {
	for _, name := range names {
		if path, err := exec.LookPath(name); err == nil && path != "" {
			return path
		}
	}
	return ""
}

func diskExists(name string) bool {
	raw, err := os.ReadFile("/proc/partitions")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 4 && fields[3] == name {
			return true
		}
	}
	return false
}

func newestPartition(targetDisk string) string {
	base := filepath.Base(targetDisk)
	raw, err := os.ReadFile("/proc/partitions")
	if err != nil {
		return ""
	}
	best := ""
	bestNumber := -1
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 4 {
			continue
		}
		name := fields[3]
		if !strings.HasPrefix(name, base) || name == base {
			continue
		}
		suffix := strings.TrimPrefix(name, base)
		suffix = strings.TrimPrefix(suffix, "p")
		n, err := strconv.Atoi(suffix)
		if err == nil && n > bestNumber {
			bestNumber = n
			best = "/dev/" + name
		}
	}
	return best
}

func writeJSONFile(path string, value map[string]any, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), perm)
}

func loadOrCreateState(path string) (State, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		var state State
		if err := json.Unmarshal(raw, &state); err != nil {
			return State{}, err
		}
		if state.FactoryID != "" && state.ClaimCode != "" {
			return state, nil
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return State{}, err
	}

	state := State{
		FactoryID: "fabricair-" + randomHex(16),
		ClaimCode: randomDigits(4),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	return state, saveState(path, state)
}

func saveState(path string, state State) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0600)
}

func writeAdoptionDisplay(state State, claimState string, message string) error {
	code := strings.TrimSpace(state.ClaimCode)
	if code == "" {
		return nil
	}
	if claimState == "" {
		claimState = "waiting"
	}
	claimed := strings.EqualFold(claimState, "claimed")
	status := "Waiting for adoption"
	instruction := "Enter this code in the TruthBook member portal to claim this local node."
	codeLabel := "Adoption code"
	if claimed {
		status = "Adopted"
		instruction = "This node is attached to a FabricAir account and is waiting for signed settings."
		codeLabel = "Node code"
	}
	if message == "" {
		message = instruction
	}

	text := fmt.Sprintf(`FabricAir Local Node
====================

Status: %s
%s: %s

%s

Portal: https://mykblend.com/truthbook/member/phone/nodes/claim/
Node: %s
Updated: %s
`,
		status,
		codeLabel,
		code,
		message,
		emptyAs(state.NodeKey, "pending spine registration"),
		time.Now().UTC().Format(time.RFC3339),
	)

	paths := []string{
		"/tmp/fabricair-adoption.txt",
		"/etc/banner",
		"/etc/issue",
	}
	for _, path := range paths {
		if err := os.WriteFile(path, []byte(text), 0644); err != nil && path == "/tmp/fabricair-adoption.txt" {
			return err
		}
	}

	portalInstruction := ""
	if !claimed {
		portalInstruction = "<p>Open the TruthBook member portal and enter this code to adopt the node.</p>"
	}
	html := fmt.Sprintf(`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FabricAir Local Node</title>
<style>
body{margin:0;font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#f7f7f3;color:#10231f}
main{max-width:720px;margin:0 auto;padding:48px 20px}
.card{border:1px solid #ded8c8;border-radius:8px;background:#fff;padding:28px;box-shadow:0 10px 28px rgba(18,25,31,.08)}
.kicker{color:#8a6b08;font-size:12px;font-weight:900;text-transform:uppercase}
h1{font-size:34px;line-height:1.08;margin:10px 0 12px}
.code{display:inline-flex;margin:18px 0;padding:14px 18px;border-radius:8px;background:#f3d36d;font-size:42px;font-weight:900;letter-spacing:.08em}
p{line-height:1.6;color:#54605a}
code{display:block;word-break:break-all;color:#10231f;background:#fbfaf6;border:1px solid #ece5d6;border-radius:8px;padding:10px}
</style>
<main><section class="card"><div class="kicker">FabricAir Local Node</div><h1>%s</h1><div class="code">%s</div><p>%s</p>%s<code>%s</code></section></main>
</html>
`, status, code, message, portalInstruction, emptyAs(state.NodeKey, "pending spine registration"))
	_ = os.MkdirAll("/www", 0755)
	_ = os.WriteFile("/www/index.html", []byte(html), 0644)

	return nil
}

func health() map[string]any {
	cpuModel, cpuCores := cpuInfo()
	memTotalMB, memAvailableMB := memInfo()
	rootTotalMB, rootFreeMB := fsInfo("/")
	persistentTotalMB, persistentFreeMB := fsInfo("/etc")
	nics := networkInventory()
	blockDevices, largestBlockMB := blockInventory()
	mounts, fabricAirMountedFreeMB := mountInventory("/mnt/fabricair-disks")
	storageDiscovery := readJSONFile("/var/run/fabricair-storage.json")
	storagePrepare := readJSONFile("/var/run/fabricair-storage-prepare.json")
	roleInstall := readJSONFile("/var/run/fabricair-role-install.json")

	return map[string]any{
		"runtime":                   runtime.GOOS + "/" + runtime.GOARCH,
		"os":                        osRelease(),
		"hostname":                  hostname(),
		"uptime_seconds":            uptimeSeconds(),
		"cpu_model":                 cpuModel,
		"cpu_cores":                 cpuCores,
		"memory_total_mb":           memTotalMB,
		"memory_available_mb":       memAvailableMB,
		"root_total_mb":             rootTotalMB,
		"root_free_mb":              rootFreeMB,
		"persistent_total_mb":       persistentTotalMB,
		"persistent_free_mb":        persistentFreeMB,
		"block_devices":             blockDevices,
		"largest_block_mb":          largestBlockMB,
		"mounts":                    mounts,
		"fabricair_mounted_free_mb": fabricAirMountedFreeMB,
		"storage_discovery":         storageDiscovery,
		"storage_prepare":           storagePrepare,
		"role_install":              roleInstall,
		"network_interfaces":        nics,
		"network_interface_count":   len(nics),
		"capability_inputs": map[string]any{
			"seafile_needs_cpu_cores_min":    4,
			"seafile_needs_memory_mb_min":    4096,
			"seafile_needs_free_disk_mb_min": 65536,
		},
		"services": map[string]string{
			"asterisk":  serviceState("asterisk"),
			"wireguard": "not_enabled_day0",
			"dhcp":      serviceState("dnsmasq"),
			"dns":       serviceState("dnsmasq"),
		},
	}
}

func serviceState(service string) string {
	initPath := "/etc/init.d/" + service
	if _, err := os.Stat(initPath); err != nil {
		return "not_installed"
	}
	if out, err := exec.Command(initPath, "running").CombinedOutput(); err == nil {
		return "running"
	} else if strings.TrimSpace(string(out)) != "" {
		return "installed"
	}
	return "installed"
}

func mountInventory(prefix string) ([]map[string]any, int64) {
	raw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return nil, 0
	}
	out := []map[string]any{}
	var fabricAirFree int64
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		device := fields[0]
		mountpoint := fields[1]
		fstype := fields[2]
		totalMB, freeMB := fsInfo(mountpoint)
		entry := map[string]any{
			"device":     device,
			"mountpoint": mountpoint,
			"type":       fstype,
			"total_mb":   totalMB,
			"free_mb":    freeMB,
		}
		if strings.HasPrefix(mountpoint, prefix+"/") || mountpoint == prefix {
			fabricAirFree += freeMB
			entry["fabricair_storage"] = true
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		return fmt.Sprint(out[i]["mountpoint"]) < fmt.Sprint(out[j]["mountpoint"])
	})
	return out, fabricAirFree
}

func readJSONFile(path string) map[string]any {
	raw, err := os.ReadFile(path)
	if err != nil {
		return map[string]any{}
	}
	out := map[string]any{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{"raw": strings.TrimSpace(string(raw))}
	}
	return out
}

func blockInventory() ([]map[string]any, int64) {
	raw, err := os.ReadFile("/proc/partitions")
	if err != nil {
		return nil, 0
	}
	out := []map[string]any{}
	var largest int64
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 4 || fields[0] == "major" {
			continue
		}
		name := fields[3]
		if name == "" || strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") {
			continue
		}
		blocks, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil {
			continue
		}
		sizeMB := blocks / 1024
		if sizeMB > largest {
			largest = sizeMB
		}
		out = append(out, map[string]any{
			"name":    name,
			"size_mb": sizeMB,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		left, _ := out[i]["size_mb"].(int64)
		right, _ := out[j]["size_mb"].(int64)
		if left == right {
			return fmt.Sprint(out[i]["name"]) < fmt.Sprint(out[j]["name"])
		}
		return left > right
	})
	return out, largest
}

func cpuInfo() (string, int) {
	raw, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return "", runtime.NumCPU()
	}
	model := ""
	cores := 0
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "model name") && model == "" {
			if parts := strings.SplitN(line, ":", 2); len(parts) == 2 {
				model = strings.TrimSpace(parts[1])
			}
		}
		if strings.HasPrefix(line, "processor") {
			cores++
		}
	}
	if cores == 0 {
		cores = runtime.NumCPU()
	}
	return model, cores
}

func memInfo() (int64, int64) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	values := map[string]int64{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.TrimSuffix(fields[0], ":")
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err == nil {
			values[key] = kb / 1024
		}
	}
	return values["MemTotal"], values["MemAvailable"]
}

func fsInfo(path string) (int64, int64) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, 0
	}
	blockSize := int64(stat.Bsize)
	total := int64(stat.Blocks) * blockSize / 1024 / 1024
	free := int64(stat.Bavail) * blockSize / 1024 / 1024
	return total, free
}

func osRelease() map[string]string {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return map[string]string{}
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		out[parts[0]] = strings.Trim(parts[1], "\"")
	}
	return out
}

func networkInventory() []map[string]any {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]map[string]any, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		ipValues := make([]string, 0, len(addrs))
		for _, addr := range addrs {
			ipValues = append(ipValues, addr.String())
		}
		sort.Strings(ipValues)
		out = append(out, map[string]any{
			"name":      iface.Name,
			"mtu":       iface.MTU,
			"flags":     iface.Flags.String(),
			"has_mac":   iface.HardwareAddr != nil,
			"addresses": ipValues,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return fmt.Sprint(out[i]["name"]) < fmt.Sprint(out[j]["name"])
	})
	return out
}

func hostname() string {
	name, err := os.Hostname()
	if err != nil {
		return ""
	}
	return name
}

func uptimeSeconds() int64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	seconds := strings.Split(fields[0], ".")[0]
	var out int64
	fmt.Sscanf(seconds, "%d", &out)
	return out
}

func lanFingerprint() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	parts := make([]string, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.HardwareAddr == nil {
			continue
		}
		parts = append(parts, iface.Name+"="+iface.HardwareAddr.String())
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])
}

func firstOutboundIP(networkAddress string) string {
	var conn net.Conn
	var err error
	if strings.HasPrefix(networkAddress, "ip6:") {
		conn, err = net.DialTimeout("udp6", strings.TrimPrefix(networkAddress, "ip6:"), 2*time.Second)
	} else {
		conn, err = net.DialTimeout("udp4", strings.TrimPrefix(networkAddress, "ip4:"), 2*time.Second)
	}
	if err != nil {
		return ""
	}
	defer conn.Close()
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || addr.IP == nil {
		return ""
	}
	return addr.IP.String()
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

func randomDigits(n int) string {
	if n <= 0 {
		return ""
	}
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	var b strings.Builder
	b.Grow(n)
	for _, value := range buf {
		b.WriteByte(byte('0' + (value % 10)))
	}
	return b.String()
}

func isFourDigitCode(value string) bool {
	if len(value) != 4 {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func emptyAs(value string, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func env(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	var seconds int
	if _, err := fmt.Sscanf(value, "%d", &seconds); err != nil || seconds <= 0 {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
