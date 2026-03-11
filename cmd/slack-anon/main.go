package main

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"slack-anon/internal/anonymize"
)

func main() {
	outDir := flag.String("o", "", "output directory (required)")
	minimize := flag.Bool("minimize", false, "strip redundant fields (blocks, team IDs, client_msg_id, etc.) to reduce file size")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: slack-anon -o <output-dir> <path> [<path>...]\n\n")
		fmt.Fprintf(os.Stderr, "Anonymize Slack export files by replacing user PII with generic placeholders.\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *outDir == "" || flag.NArg() == 0 {
		flag.Usage()
		os.Exit(1)
	}

	// Collect all JSON files from the input paths
	var jsonFiles []string
	var basePath string

	for _, p := range flag.Args() {
		info, err := os.Stat(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}

		if info.IsDir() {
			if basePath == "" {
				basePath = p
			}
			err := filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if !d.IsDir() && strings.HasSuffix(path, ".json") {
					jsonFiles = append(jsonFiles, path)
				}
				return nil
			})
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error walking %s: %v\n", p, err)
				os.Exit(1)
			}
		} else {
			if basePath == "" {
				basePath = filepath.Dir(p)
			}
			if strings.HasSuffix(p, ".json") {
				jsonFiles = append(jsonFiles, p)
			}
		}
	}

	if len(jsonFiles) == 0 {
		fmt.Fprintf(os.Stderr, "No JSON files found in the specified paths.\n")
		os.Exit(1)
	}

	// Build the user mapper from users.json if it exists
	mapper := anonymize.NewUserMapper()
	mapper.Minimize = *minimize
	for _, f := range jsonFiles {
		if filepath.Base(f) == "users.json" {
			fmt.Printf("Loading users from %s\n", f)
			if err := mapper.LoadUsersFile(f); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: could not load users file: %v\n", err)
			}
			break
		}
	}

	// Process each file
	for _, f := range jsonFiles {
		relPath, err := filepath.Rel(basePath, f)
		if err != nil {
			relPath = filepath.Base(f)
		}
		outPath := filepath.Join(*outDir, relPath)

		// Ensure output directory exists
		if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil {
			fmt.Fprintf(os.Stderr, "Error creating output dir: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Anonymizing %s -> %s\n", f, outPath)

		var transformErr error
		if filepath.Base(f) == "integration_logs.json" {
			transformErr = anonymize.TransformIntegrationLogs(mapper, f, outPath)
		} else {
			transformErr = anonymize.TransformFile(mapper, f, outPath)
		}

		if transformErr != nil {
			fmt.Fprintf(os.Stderr, "Error processing %s: %v\n", f, transformErr)
			os.Exit(1)
		}
	}

	fmt.Printf("\nDone. Anonymized %d files to %s\n", len(jsonFiles), *outDir)
}
