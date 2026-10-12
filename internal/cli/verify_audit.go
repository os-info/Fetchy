// internal/cli/verify_audit.go
package cli

import (
	"fmt"

	"github.com/os-info/Fetchy/internal/acquire"
	"github.com/spf13/cobra"
)

var verifyAuditCmd = &cobra.Command{
	Use:   "verify-audit <audit.log>",
	Short: "Verify the integrity of an HMAC-signed audit trail",
	Long: `Verify that an audit trail has not been tampered with.

Each entry in the audit trail contains an HMAC that chains to the previous entry.
If any entry is modified, the chain breaks and verification fails.

Examples:
  fetchy verify-audit image.audit.log --key-file case.key`,
	Args: cobra.ExactArgs(1),
	RunE: runVerifyAudit,
}

func init() {
	verifyAuditCmd.Flags().String("key", "", "HMAC key (string)")
	verifyAuditCmd.Flags().String("key-file", "", "Read HMAC key from file")
	RootCmd.AddCommand(verifyAuditCmd)
}

func runVerifyAudit(cmd *cobra.Command, args []string) error {
	auditPath := args[0]

	keyStr, _ := cmd.Flags().GetString("key")
	keyFile, _ := cmd.Flags().GetString("key-file")
	key, err := loadPSK(keyStr, keyFile)
	if err != nil {
		return fmt.Errorf("HMAC key required: %w", err)
	}

	fmt.Printf("Verifying audit trail: %s\n", auditPath)

	valid, badLine, err := acquire.VerifyAuditTrail(auditPath, key)
	if err != nil {
		return err
	}

	if valid {
		fmt.Println("PASSED: Audit trail integrity verified. No tampering detected.")
		return nil
	}

	fmt.Printf("FAILED: Audit trail integrity check failed at line %d.\n", badLine)
	fmt.Println("The log has been modified or the wrong key was provided.")
	return fmt.Errorf("audit trail verification failed at line %d", badLine)
}
