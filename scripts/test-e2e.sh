#!/bin/bash
# End-to-end integration tests for Fetchy
#
# Usage:
#   ./scripts/test-e2e.sh           # Run all integration tests
#   ./scripts/test-e2e.sh -v        # Run with verbose output
#   ./scripts/test-e2e.sh TestName  # Run a specific test
#
# Integration tests use the build tag 'integration' so they don't run
# with regular unit tests.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$PROJECT_ROOT"

# Parse arguments
VERBOSE=""
TEST_PATTERN=""
RACE=""

while [[ $# -gt 0 ]]; do
    case $1 in
        -v|--verbose)
            VERBOSE="-v"
            shift
            ;;
        -race)
            RACE="-race"
            shift
            ;;
        *)
            TEST_PATTERN="-run $1"
            shift
            ;;
    esac
done

echo "Running Fetchy integration tests..."
echo "========================================"

# Run integration tests
go test -tags=integration $VERBOSE $RACE $TEST_PATTERN -timeout 180s ./internal/integration/...

echo ""
echo "========================================"
echo "Integration tests completed successfully!"
