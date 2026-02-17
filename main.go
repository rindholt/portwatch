package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/broadheadlogic/portwatch/scanner"
)

func main() {
	interval := flag.Duration("i", 10*time.Second, "poll interval")
	once := flag.Bool("once", false, "scan once and exit")
	ignoreEphemeral := flag.Bool("ignore-ephemeral", false, "ignore ephemeral ports (32768-60999)")
	flag.Parse()

	fmt.Println("🔍 portwatch - monitoring listening ports")
	fmt.Printf("   interval: %s\n\n", *interval)

	baseline, err := scanner.Scan(*ignoreEphemeral)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	scanner.PrintPorts(baseline)

	if *once {
		return
	}

	fmt.Printf("\n👀 Watching for changes...\n\n")

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)

	for {
		select {
		case <-ticker.C:
			current, err := scanner.Scan(*ignoreEphemeral)
			if err != nil {
				fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
				continue
			}

			added, removed := scanner.Diff(baseline, current)

			for _, p := range added {
				fmt.Printf("[%s] ⚠ NEW    :%d  %s (pid %d)\n",
					time.Now().Format("2006-01-02 15:04:05"), p.Port, p.Process, p.PID)
			}
			for _, p := range removed {
				fmt.Printf("[%s] ✖ GONE   :%d  %s (pid %d)\n",
					time.Now().Format("2006-01-02 15:04:05"), p.Port, p.Process, p.PID)
			}

			if len(added) > 0 || len(removed) > 0 {
				baseline = current
			}

		case <-sigs:
			fmt.Println("\n👋 portwatch stopped")
			return
		}
	}
}
