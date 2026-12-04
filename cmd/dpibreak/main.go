// Command dpibreak is a local DPI circumvention helper.
//
// It runs a loopback HTTP/SOCKS5 proxy that fragments the TLS ClientHello
// across several TLS records, resolves names over DNS over HTTPS, and on
// Windows additionally intercepts the whole system with WinDivert so that
// applications which ignore the proxy settings (such as the Discord desktop
// client) are covered as well.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"dpibreak/internal/app"
	"dpibreak/internal/doh"
	"dpibreak/internal/tray"
)

func main() {
	var (
		mode           = flag.String("mode", "auto", "calisma modu: auto, proxy, system")
		proxyAddr      = flag.String("proxy", "127.0.0.1:8890", "yerel proxy adresi")
		dnsAddr        = flag.String("dns", "127.0.0.1:5354", "yerel DNS cozumleyici adresi")
		fragments      = flag.Int("frag", 4, "ClientHello'nun bolunecegi TLS record sayisi")
		systemProxy    = flag.Bool("system-proxy", true, "calisirken Windows sistem proxy'sini ac")
		consoleMode    = flag.Bool("console", false, "konsol modunda calistir (tepsi olmadan)")
		autoStart      = flag.Bool("autostart", true, "baslangicta otomatik olarak baslat")
		verbose        = flag.Bool("v", false, "ayrinti loglar")
		showVersion    = flag.Bool("version", false, "surumu goster ve cik")
		diagnoseHost   = flag.String("check", "", "verilen alan adini DoH ile coz ve cik")
	)
	flag.Parse()

	if *showVersion {
		fmt.Println("dpibreak 1.0.0")
		return
	}

	logf := func(format string, args ...any) {
		if *verbose {
			fmt.Printf(time.Now().Format("15:04:05 ")+format+"\n", args...)
		}
	}

	if *diagnoseHost != "" {
		resolver := doh.NewResolver()
		ips, err := resolver.LookupIP(context.Background(), *diagnoseHost)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cozumleme hatasi: %v\n", err)
			os.Exit(1)
		}
		for _, ip := range ips {
			fmt.Println(ip)
		}
		return
	}

	application := app.New(app.Config{
		Mode:           app.Mode(*mode),
		ProxyAddress:   *proxyAddr,
		DNSAddress:     *dnsAddr,
		FragmentParts:  *fragments,
		SetSystemProxy: *systemProxy,
		Logger:         logf,
	})

	if *consoleMode {
		runConsole(application, *autoStart, logf)
		return
	}
	runTray(application, *autoStart, logf)
}

// runConsole runs the minimal text interface.
func runConsole(application *app.App, autoStart bool, logf func(string, ...any)) {
	fmt.Println("dpibreak - yerel DPI asma araci")
	fmt.Println("komutlar: baslat, durdur, durum, coz <alan>, cik")

	if autoStart {
		if err := application.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "baslatma hatasi: %v\n", err)
		} else {
			fmt.Println("durum: calisiyor")
		}
	}

	sc := bufio.NewScanner(os.Stdin)
	for {
		fmt.Print("> ")
		if !sc.Scan() {
			break
		}
		line := strings.TrimSpace(sc.Text())
		switch strings.ToLower(line) {
		case "baslat", "start":
			if err := application.Start(); err != nil {
				fmt.Fprintf(os.Stderr, "hatasi: %v\n", err)
			} else {
				fmt.Println("durum: calisiyor")
			}
		case "durdur", "stop":
			if err := application.Stop(); err != nil {
				fmt.Fprintf(os.Stderr, "hatasi: %v\n", err)
			} else {
				fmt.Println("durum: durdu")
			}
		case "durum", "status":
			s := application.Status()
			if s.Running {
				fmt.Printf("durum: calisiyor (proxy %s, DNS %s)\n", s.ProxyAddr, s.DNSAddr)
			} else {
				fmt.Println("durum: durdu")
			}
		case "coz":
			fmt.Print("alan adi: ")
			if !sc.Scan() {
				break
			}
			host := strings.TrimSpace(sc.Text())
			ips, err := application.ResolveHost(context.Background(), host)
			if err != nil {
				fmt.Fprintf(os.Stderr, "hatasi: %v\n", err)
				continue
			}
			for _, ip := range ips {
				fmt.Println("  " + ip.String())
			}
		case "cik", "exit", "quit":
			_ = application.Stop()
			return
		case "":
			continue
		default:
			fmt.Println("bilinmeyen komut")
		}
	}
	_ = application.Stop()
}

// runTray runs the system tray icon.
func runTray(application *app.App, autoStart bool, logf func(string, ...any)) {
	var mu sync.Mutex
	running := false

	setRunning := func(v bool) {
		mu.Lock()
		running = v
		mu.Unlock()
	}

	if autoStart {
		if err := application.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "baslatma hatasi: %v\n", err)
		} else {
			setRunning(true)
		}
	}

	t := &tray.Tray{
		Title:   "dpibreak",
		Tooltip: "DPI asma araci",
		Icon:    tray.NewIcon(),
	}
	t.Run([]tray.MenuItem{
		{
			Title: "Baslat",
			Action: func() {
				mu.Lock()
				already := running
				mu.Unlock()
				if already {
					return
				}
				if err := application.Start(); err != nil {
					fmt.Fprintf(os.Stderr, "baslatma hatasi: %v\n", err)
					return
				}
				setRunning(true)
			},
		},
		{
			Title: "Durdur",
			Action: func() {
				mu.Lock()
				already := running
				mu.Unlock()
				if !already {
					return
				}
				_ = application.Stop()
				setRunning(false)
			},
		},
		{Title: "", Separator: true},
		{
			Title: "Cikis",
			Action: func() {
				_ = application.Stop()
				tray.Quit()
			},
		},
	})

	_ = application.Stop()
}

// signalHandler keeps the process alive until the user exits the tray.
func signalHandler() chan os.Signal {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	return ch
}
