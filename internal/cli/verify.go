package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/os-info/Fetchy/internal/manifest"
	"github.com/os-info/Fetchy/internal/verify"
)

var (
	verifyManifest string
	verifyVerbose  bool
	verifyQuiet    bool
)

var verifyCmd = &cobra.Command{
	Use:     "verify <path>",
	Short:   verifyShort,
	Long:    verifyLong,
	Example: verifyExample,
	Args:    cobra.ExactArgs(1),
	RunE:    runVerify,
}

func init() {
	verifyCmd.Flags().StringVarP(&verifyManifest, "manifest", "m", "", "Path to <id>.manifest.json from .fetchy-state")
	verifyCmd.Flags().BoolVarP(&verifyVerbose, "verbose", "v", false, "List every file")
	verifyCmd.Flags().BoolVarP(&verifyQuiet, "quiet", "q", false, "Print errors only")

	verifyCmd.MarkFlagRequired("manifest")

	RootCmd.AddCommand(verifyCmd)
}

func runVerify(cmd *cobra.Command, args []string) error {
	targetPath := args[0]

	// Validate flags
	if verifyVerbose && verifyQuiet {
		return fmt.Errorf("cannot use --verbose and --quiet together")
	}

	// Load manifest
	manifestData, err := os.ReadFile(verifyManifest)
	if err != nil {
		return fmt.Errorf("failed to read manifest: %w", err)
	}

	m, err := manifest.FromJSON(manifestData)
	if err != nil {
		return fmt.Errorf("failed to parse manifest: %w", err)
	}
	if err := m.Validate(); err != nil {
		return fmt.Errorf("invalid manifest: %w", err)
	}

	// Resolve target path
	absPath, err := filepath.Abs(targetPath)
	if err != nil {
		return fmt.Errorf("failed to resolve path: %w", err)
	}

	// Check if path exists
	info, err := os.Stat(absPath)
	if err != nil {
		return fmt.Errorf("target path error: %w", err)
	}

	// If target is a file, use its directory as base
	basePath := absPath
	if !info.IsDir() {
		basePath = filepath.Dir(absPath)
	}

	if !verifyQuiet {
		fmt.Printf("Verifying against manifest: %s\n", m.ID)
		fmt.Printf("Target path: %s\n", basePath)
		fmt.Printf("Files in manifest: %d\n\n", len(m.Files))
	}

	// Create verifier and run verification
	verifier := verify.NewVerifier(m, basePath)

	var results *verify.Results
	if verifyQuiet {
		results, err = verifier.Verify()
	} else {
		results, err = verifier.VerifyWithProgress(func(currentFile string, bytesVerified, totalBytes int64) {
			if verifyVerbose {
				percent := float64(0)
				if totalBytes > 0 {
					percent = float64(bytesVerified) / float64(totalBytes) * 100
				}
				fmt.Printf("  Verified: %s (%.1f%%)\n", currentFile, percent)
			}
		})
	}

	if err != nil {
		return fmt.Errorf("verification failed: %w", err)
	}

	// Print results
	printVerifyResults(results)

	// Return error if any files failed
	if results.FilesMissing > 0 || results.FilesCorrupt > 0 || results.FilesError > 0 {
		return fmt.Errorf("verification failed: %d issues found", results.FilesMissing+results.FilesCorrupt+results.FilesError)
	}

	return nil
}

func printVerifyResults(results *verify.Results) {
	if verifyQuiet {
		// Only print errors
		for _, r := range results.FileResults {
			if r.Status != verify.StatusOK {
				printFileResult(r)
			}
		}
		return
	}

	fmt.Println("=== Verification Results ===")
	fmt.Printf("Manifest ID: %s\n", results.ManifestID)
	fmt.Printf("Total files: %d\n", results.TotalFiles)
	fmt.Printf("  OK:      %d\n", results.FilesOK)
	fmt.Printf("  Missing: %d\n", results.FilesMissing)
	fmt.Printf("  Corrupt: %d\n", results.FilesCorrupt)
	fmt.Printf("  Errors:  %d\n", results.FilesError)

	if len(results.ExtraFiles) > 0 {
		fmt.Printf("\nExtra files (not in manifest): %d\n", len(results.ExtraFiles))
		if verifyVerbose {
			for _, f := range results.ExtraFiles {
				fmt.Printf("  + %s\n", f)
			}
		}
	}

	// Print details for non-OK files
	hasIssues := false
	for _, r := range results.FileResults {
		if r.Status != verify.StatusOK {
			if !hasIssues {
				fmt.Println("\n=== File Issues ===")
				hasIssues = true
			}
			printFileResult(r)
		}
	}

	// Print all file details in verbose mode
	if verifyVerbose && !hasIssues {
		fmt.Println("\n=== All Files ===")
		for _, r := range results.FileResults {
			printFileResult(r)
		}
	}

	fmt.Println()
	if results.FilesOK == results.TotalFiles && len(results.ExtraFiles) == 0 {
		fmt.Println("All files verified successfully!")
	} else if results.FilesOK == results.TotalFiles {
		fmt.Println("All manifest files verified successfully.")
		fmt.Printf("Note: %d extra files found that are not in the manifest.\n", len(results.ExtraFiles))
	} else {
		fmt.Println("Verification completed with issues.")
	}
}

func printFileResult(r verify.FileResult) {
	statusIcon := getStatusIcon(r.Status)
	fmt.Printf("%s %s: %s\n", statusIcon, r.Path, r.Status)

	if r.Status == verify.StatusSizeMismatch {
		fmt.Printf("    Expected: %d bytes, Actual: %d bytes\n", r.ExpectedSize, r.ActualSize)
	}

	if r.Status == verify.StatusHashMismatch && len(r.MismatchChunks) > 0 {
		fmt.Printf("    Corrupted chunks: %v\n", r.MismatchChunks)
	}

	if r.Error != nil {
		fmt.Printf("    Error: %v\n", r.Error)
	}
}

func getStatusIcon(status verify.Status) string {
	switch status {
	case verify.StatusOK:
		return "[OK]"
	case verify.StatusMissing:
		return "[MISSING]"
	case verify.StatusSizeMismatch:
		return "[SIZE]"
	case verify.StatusHashMismatch:
		return "[CORRUPT]"
	case verify.StatusError:
		return "[ERROR]"
	default:
		return "[?]"
	}
}
