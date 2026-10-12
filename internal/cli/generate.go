package cli

import (
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/os-info/Fetchy/internal/acquire"
	"github.com/os-info/Fetchy/internal/agent"
	"github.com/os-info/Fetchy/internal/pathfind"
	"github.com/spf13/cobra"
)

// SECURITY: Validates values before interpolation into -ldflags -X strings.
// Prevents injection of arbitrary linker flags via spaces or shell metacharacters.
var safeLdflagRe = regexp.MustCompile(`^[a-zA-Z0-9._:/@=,+\-]+$`)

func validateGenerateProfile(profile, targetOS string) error {
	p, err := acquire.ParseProfile(profile)
	if err != nil {
		return err
	}
	if p == acquire.ProfileRecover {
		return fmt.Errorf("invalid profile: recover (valid: full-disk, triage, memory, all)")
	}
	if err := acquire.ProfileOKForOS(p, targetOS); err != nil {
		return err
	}
	if p == acquire.ProfileAll && targetOS != "linux" {
		fmt.Fprintf(os.Stderr, "note: --profile all on %s is triage + full-disk; memory is Linux-only\n", targetOS)
	}
	return nil
}

func validateLdflagValue(name, value string) error {
	if value == "" {
		return nil
	}
	if !safeLdflagRe.MatchString(value) {
		return fmt.Errorf("--%s contains unsafe characters for ldflags embedding: %q (allowed: alphanumeric . _ : / @ = , + -)", name, value)
	}
	return nil
}

func validatePhoneHome(value string) error {
	if value == "" {
		return nil
	}
	if !strings.HasPrefix(value, "https://") {
		return fmt.Errorf("--phone-home must be an https:// URL")
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("--phone-home must be an https:// URL")
	}
	return validateLdflagValue("phone-home", value)
}

var generateCmd = &cobra.Command{
	Use:     "generate-agent",
	Short:   generateShort,
	Long:    generateLong,
	Example: generateExample,
	RunE:    runGenerate,
}

func init() {
	generateCmd.Flags().String("os", runtime.GOOS, "Target OS: windows, linux, darwin")
	generateCmd.Flags().String("arch", runtime.GOARCH, "Target arch: amd64, arm64, arm")
	generateCmd.Flags().String("server", "", "Collector (host = :443 pathfind; host:port = pin)")
	generateCmd.Flags().String("key", "", "PSK on the command line (prefer --key-file)")
	generateCmd.Flags().String("key-file", "", "Read PSK from file (same file the collector uses)")
	generateCmd.Flags().String("key-id", "", "SNI tenant id to embed (default: basename of --key-file)")
	generateCmd.Flags().String("slot", "", "Relay collector slot to embed (send --slot)")
	generateCmd.Flags().String("profile", "full-disk", "full-disk, triage, memory (Linux), or all")
	generateCmd.Flags().String("mode", "auto", "auto, interactive, or headless")
	generateCmd.Flags().String("case", "", "Embedded case tag sent on the wire")
	generateCmd.Flags().String("examiner", "", "Embedded examiner name")
	generateCmd.Flags().String("org", "", "Embedded organization")
	generateCmd.Flags().String("notes", "", "Embedded notes")
	generateCmd.Flags().String("format", "raw", "Embedded local format: raw, split, e01, aff4")
	generateCmd.Flags().String("phone-home", "", "HTTPS URL for diagnostic reports")
	generateCmd.Flags().Bool("phone-home-include-case", false, "Include case number in phone-home reports")
	generateCmd.Flags().StringP("output", "o", "", "Output binary path")
	generateCmd.Flags().String("patch", "", "Stamp config into this template binary (no Go toolchain)")
	generateCmd.Flags().Bool("build-template", false, "Compile a placeholder binary for later --patch")
	generateCmd.Flags().Int("connections", 0, "Embed data connections 1-16 (0 = agent default 4)")
	generateCmd.Flags().Int("piece-size", 0, "Embed piece size in MiB, power of two 1-16 (0 = default)")
	generateCmd.Flags().Int("block-size", 0, "Embed block size in KiB, power of two 16-1024 (0 = default)")

	generateCmd.MarkFlagRequired("output")

	RootCmd.AddCommand(generateCmd)
}

func runGenerate(cmd *cobra.Command, args []string) error {
	targetOS, _ := cmd.Flags().GetString("os")
	targetArch, _ := cmd.Flags().GetString("arch")
	server, _ := cmd.Flags().GetString("server")
	keyStr, _ := cmd.Flags().GetString("key")
	keyFile, _ := cmd.Flags().GetString("key-file")
	profile, _ := cmd.Flags().GetString("profile")
	mode, _ := cmd.Flags().GetString("mode")
	caseNum, _ := cmd.Flags().GetString("case")
	examiner, _ := cmd.Flags().GetString("examiner")
	org, _ := cmd.Flags().GetString("org")
	notes, _ := cmd.Flags().GetString("notes")
	format, _ := cmd.Flags().GetString("format")
	phoneHome, _ := cmd.Flags().GetString("phone-home")
	includeCase, _ := cmd.Flags().GetBool("phone-home-include-case")
	output, _ := cmd.Flags().GetString("output")
	patchTemplate, _ := cmd.Flags().GetString("patch")
	buildTemplate, _ := cmd.Flags().GetBool("build-template")

	// Mode 1: Build a template binary with sentinel placeholders
	if buildTemplate {
		return runBuildTemplate(cmd, targetOS, targetArch, output)
	}

	// Mode 2: Patch a template binary (no Go toolchain needed)
	if patchTemplate != "" {
		return runPatchTemplate(cmd, patchTemplate, output, server, keyStr, keyFile,
			profile, mode, caseNum, examiner, org, notes, format, phoneHome)
	}

	// Mode 3: Full compilation (original behavior, requires Go toolchain)
	if server == "" {
		return fmt.Errorf("--server is required (use --build-template for template mode)")
	}
	if _, err := pathfind.ParseEndpoint(server); err != nil {
		return fmt.Errorf("--server: %w", err)
	}

	// Load and hex-encode PSK
	psk, err := loadPSK(keyStr, keyFile)
	if err != nil {
		return err
	}
	pskHex := hex.EncodeToString(psk)

	if err := validateGenerateProfile(profile, targetOS); err != nil {
		return err
	}

	// Validate mode
	switch mode {
	case "auto", "interactive", "headless":
		// valid
	default:
		return fmt.Errorf("invalid mode: %s", mode)
	}

	// Validate target OS/arch
	switch targetOS {
	case "windows", "linux", "darwin":
		// valid
	default:
		return fmt.Errorf("unsupported OS: %s (valid: windows, linux, darwin)", targetOS)
	}
	switch targetArch {
	case "amd64", "arm64", "arm":
		// valid
	default:
		return fmt.Errorf("unsupported arch: %s (valid: amd64, arm64, arm)", targetArch)
	}

	// SECURITY: Validate all values that will be interpolated into ldflags
	// to prevent linker flag injection (C1 — CRITICAL).
	flagChecks := map[string]string{
		"server":   server,
		"case":     caseNum,
		"examiner": examiner,
		"org":      org,
		"notes":    notes,
		"format":   format,
		"profile":  profile,
		"mode":     mode,
	}
	for flagName, flagVal := range flagChecks {
		if err := validateLdflagValue(flagName, flagVal); err != nil {
			return err
		}
	}
	if err := validatePhoneHome(phoneHome); err != nil {
		return err
	}

	// Find module root (where go.mod lives)
	moduleRoot, err := findModuleRoot()
	if err != nil {
		return fmt.Errorf("cannot find go.mod: %w (Go toolchain required for agent generation)", err)
	}

	// Build ldflags for config injection
	module, err := readModulePath(moduleRoot)
	if err != nil {
		return err
	}
	agentPkg := module + "/internal/agent"
	versionPkg := module + "/pkg/version"

	ldflags := []string{
		fmt.Sprintf("-X %s.embeddedServerAddr=%s", agentPkg, server),
		fmt.Sprintf("-X %s.embeddedPSKHex=%s", agentPkg, pskHex),
		fmt.Sprintf("-X %s.embeddedProfile=%s", agentPkg, profile),
		fmt.Sprintf("-X %s.embeddedMode=%s", agentPkg, mode),
		fmt.Sprintf("-X %s.Version=%s", versionPkg, "agent"),
	}

	if caseNum != "" {
		ldflags = append(ldflags, fmt.Sprintf("-X %s.embeddedCaseNumber=%s", agentPkg, caseNum))
	}
	keyIDFlag, _ := cmd.Flags().GetString("key-id")
	keyID, err := resolveKeyID(keyIDFlag, keyFile)
	if err != nil {
		return fmt.Errorf("invalid --key-id: %w", err)
	}
	if keyID != "" {
		if err := validateLdflagValue("key-id", keyID); err != nil {
			return err
		}
		ldflags = append(ldflags, fmt.Sprintf("-X %s.embeddedKeyID=%s", agentPkg, keyID))
	}
	if slot, _ := cmd.Flags().GetString("slot"); slot != "" {
		if err := validateLdflagValue("slot", slot); err != nil {
			return err
		}
		ldflags = append(ldflags, fmt.Sprintf("-X %s.embeddedSlot=%s", agentPkg, slot))
	}
	if examiner != "" {
		ldflags = append(ldflags, fmt.Sprintf("-X %s.embeddedExaminer=%s", agentPkg, examiner))
	}
	if org != "" {
		ldflags = append(ldflags, fmt.Sprintf("-X %s.embeddedOrg=%s", agentPkg, org))
	}
	if notes != "" {
		ldflags = append(ldflags, fmt.Sprintf("-X %s.embeddedNotes=%s", agentPkg, notes))
	}
	if format != "" {
		ldflags = append(ldflags, fmt.Sprintf("-X %s.embeddedFormat=%s", agentPkg, format))
	}
	if phoneHome != "" {
		ldflags = append(ldflags, fmt.Sprintf("-X %s.embeddedPhoneHome=%s", agentPkg, phoneHome))
	}
	if includeCase {
		ldflags = append(ldflags, fmt.Sprintf("-X %s.embeddedPhoneHomeIncludeCase=1", agentPkg))
	}

	conns, _ := cmd.Flags().GetInt("connections")
	pieceMiB, _ := cmd.Flags().GetInt("piece-size")
	blockKiB, _ := cmd.Flags().GetInt("block-size")
	if cmd.Flags().Changed("connections") {
		if conns < 1 || conns > 16 {
			return fmt.Errorf("--connections must be between 1 and 16")
		}
		val := strconv.Itoa(conns)
		if err := validateLdflagValue("connections", val); err != nil {
			return err
		}
		ldflags = append(ldflags, fmt.Sprintf("-X %s.embeddedConnections=%s", agentPkg, val))
	}
	if cmd.Flags().Changed("piece-size") {
		if !isPowerOfTwoInt(pieceMiB) || pieceMiB < 1 || pieceMiB > 16 {
			return fmt.Errorf("--piece-size must be a power of two between 1 and 16")
		}
		val := strconv.Itoa(pieceMiB)
		if err := validateLdflagValue("piece-size", val); err != nil {
			return err
		}
		ldflags = append(ldflags, fmt.Sprintf("-X %s.embeddedPieceSize=%s", agentPkg, val))
	}
	if cmd.Flags().Changed("block-size") {
		if !isPowerOfTwoInt(blockKiB) || blockKiB < 16 || blockKiB > 1024 {
			return fmt.Errorf("--block-size must be a power of two between 16 and 1024")
		}
		if cmd.Flags().Changed("piece-size") && int64(blockKiB)<<10 > int64(pieceMiB)<<20 {
			return fmt.Errorf("--block-size must be ≤ --piece-size")
		}
		val := strconv.Itoa(blockKiB)
		if err := validateLdflagValue("block-size", val); err != nil {
			return err
		}
		ldflags = append(ldflags, fmt.Sprintf("-X %s.embeddedBlockSize=%s", agentPkg, val))
	}

	// Add -s -w to strip debug info and reduce binary size
	ldflags = append(ldflags, "-s", "-w")

	ldflagStr := strings.Join(ldflags, " ")

	// Resolve output path
	absOutput, err := filepath.Abs(output)
	if err != nil {
		return fmt.Errorf("invalid output path: %w", err)
	}

	// Add .exe for Windows if not present
	if targetOS == "windows" && !strings.HasSuffix(absOutput, ".exe") {
		absOutput += ".exe"
	}

	fmt.Printf("Generating agent:\n")
	fmt.Printf("  Target:   %s/%s\n", targetOS, targetArch)
	fmt.Printf("  Server:   %s\n", server)
	fmt.Printf("  Profile:  %s\n", profile)
	fmt.Printf("  Mode:     %s\n", mode)
	fmt.Printf("  Output:   %s\n", absOutput)

	// Run go build
	buildCmd := exec.Command("go", "build",
		"-ldflags", ldflagStr,
		"-o", absOutput,
		"./cmd/fetchy",
	)
	buildCmd.Dir = moduleRoot
	buildCmd.Env = append(os.Environ(),
		"GOOS="+targetOS,
		"GOARCH="+targetArch,
		"CGO_ENABLED=0",
	)
	buildCmd.Stdout = os.Stdout
	buildCmd.Stderr = os.Stderr

	fmt.Println("  Building...")
	if err := buildCmd.Run(); err != nil {
		return fmt.Errorf("go build failed: %w", err)
	}

	// Agent binaries embed the PSK; never leave them world-readable (M-7).
	if err := os.Chmod(absOutput, 0700); err != nil {
		return fmt.Errorf("chmod agent: %w", err)
	}

	// Show file size
	info, err := os.Stat(absOutput)
	if err == nil {
		sizeMB := float64(info.Size()) / 1024 / 1024
		fmt.Printf("  Size:     %.1f MB\n", sizeMB)
	}

	fmt.Printf("\nAgent generated: %s\n", absOutput)
	fmt.Println("Transfer this file to the target machine and run it.")
	return nil
}

// runBuildTemplate builds a template binary with sentinel placeholders.
// This template can later be patched with PatchBinary without Go toolchain.
func runBuildTemplate(cmd *cobra.Command, targetOS, targetArch, output string) error {
	// Validate target OS/arch
	switch targetOS {
	case "windows", "linux", "darwin":
	default:
		return fmt.Errorf("unsupported OS: %s", targetOS)
	}
	switch targetArch {
	case "amd64", "arm64", "arm":
	default:
		return fmt.Errorf("unsupported arch: %s", targetArch)
	}

	moduleRoot, err := findModuleRoot()
	if err != nil {
		return fmt.Errorf("cannot find go.mod: %w", err)
	}

	absOutput, err := filepath.Abs(output)
	if err != nil {
		return fmt.Errorf("invalid output path: %w", err)
	}
	if targetOS == "windows" && !strings.HasSuffix(absOutput, ".exe") {
		absOutput += ".exe"
	}

	module, err := readModulePath(moduleRoot)
	if err != nil {
		return err
	}
	ldflags := agent.LdflagsForTemplate(module) + " -s -w"

	fmt.Printf("Building template binary:\n")
	fmt.Printf("  Target:  %s/%s\n", targetOS, targetArch)
	fmt.Printf("  Output:  %s\n", absOutput)

	buildCmd := exec.Command("go", "build",
		"-ldflags", ldflags,
		"-o", absOutput,
		"./cmd/fetchy",
	)
	buildCmd.Dir = moduleRoot
	buildCmd.Env = append(os.Environ(),
		"GOOS="+targetOS,
		"GOARCH="+targetArch,
		"CGO_ENABLED=0",
	)
	buildCmd.Stdout = os.Stdout
	buildCmd.Stderr = os.Stderr

	fmt.Println("  Building...")
	if err := buildCmd.Run(); err != nil {
		return fmt.Errorf("go build failed: %w", err)
	}

	if err := os.Chmod(absOutput, 0700); err != nil {
		return fmt.Errorf("chmod agent: %w", err)
	}

	info, err := os.Stat(absOutput)
	if err == nil {
		fmt.Printf("  Size:    %.1f MB\n", float64(info.Size())/1024/1024)
	}
	fmt.Printf("\nTemplate binary built: %s\n", absOutput)
	fmt.Println("Use --patch to inject config without Go toolchain.")
	return nil
}

// runPatchTemplate patches a pre-built template binary with config values.
func runPatchTemplate(cmd *cobra.Command, templatePath, output, server, keyStr, keyFile,
	profile, mode, caseNum, examiner, org, notes, format, phoneHome string) error {

	if server == "" {
		return fmt.Errorf("--server is required for patching")
	}
	if _, err := pathfind.ParseEndpoint(server); err != nil {
		return fmt.Errorf("--server: %w", err)
	}

	targetOS, _ := cmd.Flags().GetString("os")
	if err := validateGenerateProfile(profile, targetOS); err != nil {
		return err
	}

	psk, err := loadPSK(keyStr, keyFile)
	if err != nil {
		return err
	}
	pskHex := hex.EncodeToString(psk)

	if err := validatePhoneHome(phoneHome); err != nil {
		return err
	}

	absOutput, err := filepath.Abs(output)
	if err != nil {
		return fmt.Errorf("invalid output path: %w", err)
	}

	fmt.Printf("Patching template binary:\n")
	fmt.Printf("  Template: %s\n", templatePath)
	fmt.Printf("  Server:   %s\n", server)
	fmt.Printf("  Profile:  %s\n", profile)
	fmt.Printf("  Mode:     %s\n", mode)
	fmt.Printf("  Output:   %s\n", absOutput)

	cfg := agent.PatchConfig{
		ServerAddr: server,
		PSKHex:     pskHex,
		Profile:    profile,
		Mode:       mode,
		CaseNumber: caseNum,
		Examiner:   examiner,
		Org:        org,
		Notes:      notes,
		Format:     format,
		PhoneHome:  phoneHome,
	}

	if err := agent.PatchBinary(templatePath, absOutput, cfg); err != nil {
		return fmt.Errorf("patching failed: %w", err)
	}

	info, err := os.Stat(absOutput)
	if err == nil {
		fmt.Printf("  Size:     %.1f MB\n", float64(info.Size())/1024/1024)
	}
	fmt.Printf("\nPatched agent: %s\n", absOutput)
	fmt.Println("Transfer this file to the target machine and run it.")
	return nil
}

func readModulePath(root string) (string, error) {
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return "", fmt.Errorf("failed to read go.mod: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "module ") {
			mod := strings.TrimSpace(strings.TrimPrefix(line, "module "))
			if mod == "" {
				return "", fmt.Errorf("empty module path in go.mod")
			}
			return mod, nil
		}
	}
	return "", fmt.Errorf("no module line in go.mod")
}

// findModuleRoot walks up from CWD looking for go.mod
func findModuleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found in any parent directory")
		}
		dir = parent
	}
}
