package cli

import (
	"strings"
	"testing"

	"github.com/os-info/Fetchy/internal/receiver"
	"github.com/spf13/cobra"
)

func TestRootCmd_SilencesRuntimeUsage(t *testing.T) {
	if !RootCmd.SilenceErrors {
		t.Fatal("root should SilenceErrors so failures print once")
	}
	if RootCmd.PersistentPreRun == nil {
		t.Fatal("root PersistentPreRun should silence usage after flags parse")
	}
}

func TestSendFlags_Defaults(t *testing.T) {
	n, err := sendCmd.Flags().GetInt("connections")
	if err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Fatalf("connections default = %d, want 4", n)
	}
	piece, err := sendCmd.Flags().GetInt("piece-size")
	if err != nil {
		t.Fatal(err)
	}
	if piece != 4 {
		t.Fatalf("piece-size default = %d, want 4", piece)
	}
	block, err := sendCmd.Flags().GetInt("block-size")
	if err != nil {
		t.Fatal(err)
	}
	if block != 256 {
		t.Fatalf("block-size default = %d, want 256", block)
	}
	ka, err := sendCmd.Flags().GetInt("keepalive")
	if err != nil {
		t.Fatal(err)
	}
	if ka != 120 {
		t.Fatalf("keepalive default = %d, want 120", ka)
	}
}

func TestAcquireFlags_Defaults(t *testing.T) {
	n, err := acquireCmd.Flags().GetInt("connections")
	if err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Fatalf("acquire connections default = %d, want 4", n)
	}
	if f := acquireCmd.Flags().Lookup("parallel"); f == nil || !f.Hidden {
		t.Fatal("expected --parallel to be a hidden alias")
	}
	if f := sendCmd.Flags().Lookup("parallel"); f == nil || !f.Hidden {
		t.Fatal("expected send --parallel to be a hidden alias")
	}
}

func TestClientFlags_AllowSleepDefaultOff(t *testing.T) {
	for _, cmd := range []*cobra.Command{sendCmd, acquireCmd, getCmd} {
		f := cmd.Flags().Lookup("allow-sleep")
		if f == nil {
			t.Fatalf("%s missing --allow-sleep", cmd.Name())
		}
		v, err := cmd.Flags().GetBool("allow-sleep")
		if err != nil {
			t.Fatal(err)
		}
		if v {
			t.Fatalf("%s --allow-sleep default true, want false (stay awake)", cmd.Name())
		}
	}
	if receiveCmd.Flags().Lookup("allow-sleep") != nil {
		t.Fatal("receive must not take --allow-sleep")
	}
}

func TestClientFlags_PersistDefaultOff(t *testing.T) {
	for _, cmd := range []*cobra.Command{sendCmd, acquireCmd} {
		f := cmd.Flags().Lookup("persist")
		if f == nil {
			t.Fatalf("%s missing --persist", cmd.Name())
		}
		v, err := cmd.Flags().GetBool("persist")
		if err != nil {
			t.Fatal(err)
		}
		if v {
			t.Fatalf("%s --persist default true, want false", cmd.Name())
		}
	}
	if receiveCmd.Flags().Lookup("persist") != nil {
		t.Fatal("receive must not take --persist")
	}
}

func TestHoldIdleSleep_AllowSleepIsNoop(t *testing.T) {
	c := &cobra.Command{Use: "t"}
	registerAllowSleepFlag(c)
	if err := c.Flags().Set("allow-sleep", "true"); err != nil {
		t.Fatal(err)
	}
	rel := holdIdleSleep(c)
	rel()
	rel()
}

func TestReceiveFlags_PortOptional(t *testing.T) {
	if receiveCmd.Flags().Lookup("port") == nil {
		t.Fatal("missing --port")
	}
	if receiveCmd.Flags().Lookup("listen") == nil {
		t.Fatal("missing --listen")
	}
	if receiveCmd.Flags().Lookup("relay") == nil {
		t.Fatal("missing --relay")
	}
	if receiveCmd.Flags().Lookup("token-file") == nil {
		t.Fatal("missing --token-file")
	}
}

func TestDefaultListenSpec_IncludesUnprivilegedFallback(t *testing.T) {
	spec, err := receiver.ParseListenSpec(defaultListenSpec)
	if err != nil {
		t.Fatal(err)
	}
	var has9443 bool
	for _, p := range spec.TCP {
		if p == 9443 {
			has9443 = true
		}
	}
	if !has9443 {
		t.Fatalf("default listen %q should include tcp/9443 for unprivileged receive", defaultListenSpec)
	}
}

func TestGenerateFlags_OptionalTransfer(t *testing.T) {
	for _, name := range []string{"connections", "piece-size", "block-size"} {
		if generateCmd.Flags().Lookup(name) == nil {
			t.Fatalf("generate-agent missing --%s", name)
		}
	}
}

func TestReadModulePath_FromGoMod(t *testing.T) {
	root, err := findModuleRoot()
	if err != nil {
		t.Fatal(err)
	}
	mod, err := readModulePath(root)
	if err != nil {
		t.Fatal(err)
	}
	if mod == "" {
		t.Fatal("empty module path")
	}
	if !strings.HasSuffix(mod, "/Fetchy") {
		t.Fatalf("unexpected module path %s", mod)
	}
}

func TestValidateLdflagValue_HostnameOnlyServer(t *testing.T) {
	if err := validateLdflagValue("server", "collect.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := validateLdflagValue("server", "collect.example.com:9443"); err != nil {
		t.Fatal(err)
	}
}

func TestValidatePhoneHome(t *testing.T) {
	if err := validatePhoneHome(""); err != nil {
		t.Fatal(err)
	}
	if err := validatePhoneHome("https://diag.example.com/report"); err != nil {
		t.Fatal(err)
	}
	if err := validatePhoneHome("http://diag.example.com/report"); err == nil {
		t.Fatal("plain HTTP must be rejected")
	}
	if err := validatePhoneHome("https://diag.example.com/report;id"); err == nil {
		t.Fatal("unsafe ldflag chars must be rejected")
	}
}

func TestGenerateFlags_PhoneHomeIncludeCaseOff(t *testing.T) {
	v, err := generateCmd.Flags().GetBool("phone-home-include-case")
	if err != nil {
		t.Fatal(err)
	}
	if v {
		t.Fatal("phone-home-include-case must default off")
	}
}
