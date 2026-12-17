package execproc

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// TestHelperProcess 是被测试进程自身作为子进程运行的辅助入口。
func TestHelperProcess(t *testing.T) {
	if os.Getenv("EXECPROC_HELPER") != "1" {
		return
	}
	switch os.Getenv("EXECPROC_MODE") {
	case "lines":
		for i := 0; i < 3; i++ {
			fmt.Printf("line-%d\n", i)
		}
	case "flood":
		payload := strings.Repeat("x", 256)
		for i := 0; i < 20000; i++ {
			fmt.Println(payload)
		}
	case "fail":
		fmt.Fprintln(os.Stderr, "boom")
		os.Exit(3)
	case "sleep":
		time.Sleep(10 * time.Second)
	}
	os.Exit(0)
}

func helperSpec(mode string) Spec {
	return Spec{
		Name: "helper",
		Path: os.Args[0],
		Args: []string{"-test.run=TestHelperProcess"},
		Env:  append(os.Environ(), "EXECPROC_HELPER=1", "EXECPROC_MODE="+mode),
	}
}

func TestRunReadsAllLines(t *testing.T) {
	var lines []string
	outcome, err := Run(context.Background(), helperSpec("lines"), Options{}, func(line []byte) (bool, error) {
		lines = append(lines, string(line))
		return false, nil
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(lines) != 3 || lines[0] != "line-0" || lines[2] != "line-2" {
		t.Fatalf("lines = %#v", lines)
	}
	if outcome.Killed {
		t.Fatal("normal completion must not be marked as killed")
	}
}

func TestRunStopsEarlyWithoutBlocking(t *testing.T) {
	deadline := time.Now().Add(5 * time.Second)
	received := 0
	outcome, err := Run(context.Background(), helperSpec("flood"), Options{}, func([]byte) (bool, error) {
		received++
		return received >= 1, nil
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !outcome.Killed {
		t.Fatal("early stop should kill the process")
	}
	if time.Now().After(deadline) {
		t.Fatal("early stop blocked on a full stdout pipe")
	}
}

func TestRunReportsExitFailure(t *testing.T) {
	outcome, err := Run(context.Background(), helperSpec("fail"), Options{}, func([]byte) (bool, error) {
		return false, nil
	})
	if err == nil {
		t.Fatal("expected failure")
	}
	if !strings.Contains(err.Error(), "boom") {
		t.Fatalf("error should include stderr: %v", err)
	}
	if outcome.ExitCode != 3 {
		t.Fatalf("exit code = %d, want 3", outcome.ExitCode)
	}
}

func TestRunHonorsContextCancel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	started := time.Now()
	_, err := Run(ctx, helperSpec("sleep"), Options{}, func([]byte) (bool, error) {
		return false, nil
	})
	if err == nil {
		t.Fatal("expected context error")
	}
	if time.Since(started) > 5*time.Second {
		t.Fatal("context cancel did not terminate the process promptly")
	}
}
