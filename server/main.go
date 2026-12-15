package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"golang.org/x/sys/unix"
)

// ==================== Main ====================

func main() {
	listen := flag.String("listen", "0.0.0.0:56000", "DTLS адрес")
	listenRaw := flag.String("listen-raw", "", "дополнительный адрес для raw-IP клиентов (свой TUN/NAT); пусто = выключено")
	// MRTT работает только с raw-IP (DTLS-SRTP / WRAP-SRTP), WireGuard вырезан; флаги ниже
	// принимаются ради уже установленных служб и ничего не меняют.
	flag.Bool("native-only", true, "совместимость: MRTT всегда работает в этом режиме")
	flag.String("listen-direct", "", "совместимость: не используется")
	flag.Int("wg-port", 0, "совместимость: не используется")
	adminListen := flag.String("admin-listen", "", "HTTPS адрес admin API; пусто = выключено")
	adminTokenFile := flag.String("admin-token-file", "", "файл токена admin API")
	adminCert := flag.String("admin-cert", "", "TLS сертификат admin API")
	adminKey := flag.String("admin-key", "", "TLS ключ admin API")
	configDir := flag.String("config-dir", "/etc/mrtt", "директория конфигурации")
	mainPass := flag.String("password", "", "ключ доступа для старой конфигурации")
	mainPassFile := flag.String("password-file", "", "файл ключа доступа для старой конфигурации")
	legacyAccessFile := flag.String("import-legacy-access-file", "", "перенести прежний ключ в обычный профиль и завершить работу")
	dnsFlag := flag.String("dns", "8.8.8.8", "DNS серверы для клиентов")
	iface := flag.String("iface", "", "имя TUN (в режиме --instance: mrtt1)")
	tunAddr := flag.String("tun-addr", "", "IPv4-адрес TUN в формате CIDR (/16–/24)")
	instance := flag.String("instance", "", "имя экземпляра под управлением панели")
	flag.BoolVar(&allowPrivateRaw, "allow-private-raw", false, "разрешить выданным профилям RAW доступ к локальным сетям и хосту")
	tuneTCP := flag.Bool("tune-tcp", false, "изменить общие TCP-настройки сетевого пространства")
	flag.BoolVar(&noNAT, "no-nat", false, "не менять sysctl, NAT и правила файрвола")
	legacyProfileHTTP := flag.Bool("legacy-profile-http", false, "разрешить старый незашифрованный API устройств")
	noWeb := flag.Bool("no-web", false, "выключить HTTP API и HTTPS admin API")
	bindings := flag.String("turn-bindings", "", "закрытый JSON-реестр привязок TURN для HTTPS API")
	maxAccounts := flag.String("provider-accounts-dir", "", "закрытая директория зашифрованных аккаунтов VK/MAX")
	maxKeyFile := flag.String("provider-key-file", "", "файл ключа шифрования аккаунтов (32 байта в base64)")
	maxImport := flag.String("provider-import", "", "импортировать аккаунт с указанным ID из stdin и выйти")
	providerList := flag.Bool("provider-list", false, "вывести идентификаторы привязанных аккаунтов")
	providerRemove := flag.String("provider-remove", "", "удалить аккаунт и отозвать его привязки")
	issueBinding := flag.Bool("issue-turn-binding", false, "выдать ключи MRTT по JSON из stdin")
	manageLimitsFlag := flag.Bool("worker-limits", false, "сервис привязки по умолчанию: JSON-запрос get/default на stdin")
	manageExitsFlag := flag.Bool("exits", false, "выходы каскада: JSON-запрос get/set/config на stdin")
	warpMasqueFlag := flag.String("warp-masque", "", "регистрация или отзыв WARP MASQUE")
	listBindings := flag.Bool("list-turn-bindings", false, "вывести аккаунты VK/MAX конфигов из JSON {\"passwords\":[...]} на stdin")
	flag.StringVar(maxAccounts, "max-accounts-dir", "", "совместимость: --provider-accounts-dir")
	flag.StringVar(maxKeyFile, "max-key-file", "", "совместимость: --provider-key-file")
	flag.StringVar(maxImport, "max-import", "", "совместимость: --provider-import")
	desired := flag.String("desired", "", "путь к JSON со списком паролей панели")
	routingTemplate := flag.String("routing-template", "", "файл доменов для app_routing.template_domains")
	flag.Int("max-passwords", 0, "совместимость с панелью; не ограничивает число паролей")
	flag.Parse()
	if *warpMasqueFlag != "" {
		if err := runWarpMasque(*warpMasqueFlag); err != nil {
			log.Fatal(err)
		}
		return
	}
	// The Android owner tools provision these private files on app-managed VPSes.
	if !*noWeb && *adminListen != "" && *configDir == "/etc/mrtt" && *instance == "" {
		if candidate := filepath.Join(*configDir, "turn-bindings.json"); *bindings == "" {
			if _, err := os.Stat(candidate); err == nil {
				*bindings = candidate
			}
		}
		if candidate := filepath.Join(*configDir, "max-accounts"); *bindings != "" && *maxAccounts == "" && *maxKeyFile == "" {
			if _, err := os.Stat(candidate); err == nil {
				*maxAccounts = candidate
				*maxKeyFile = filepath.Join(*configDir, "max.key")
			}
		}
	}
	if *manageLimitsFlag {
		reply, err := manageWorkerLimits(filepath.Join(*configDir, "worker-limits.json"), os.Stdin)
		if err != nil {
			log.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(reply); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *manageExitsFlag {
		reply, err := manageExits(filepath.Join(*configDir, "exits.json"), os.Stdin)
		if err != nil {
			if encodeErr := json.NewEncoder(os.Stdout).Encode(map[string]string{"error": err.Error()}); encodeErr != nil {
				log.Fatal(encodeErr)
			}
			os.Exit(1)
		}
		if err := json.NewEncoder(os.Stdout).Encode(reply); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *listBindings {
		listed, err := listConfigBindings(*bindings, os.Stdin)
		if err != nil {
			log.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(listed); err != nil {
			log.Fatal(err)
		}
		return
	}
	var addr *net.UDPAddr
	if !*providerList && *providerRemove == "" && !*issueBinding && *maxImport == "" {
		// Validate the serving address before touching runtime files or networking.
		var err error
		addr, err = net.ResolveUDPAddr("udp", *listen)
		if err != nil {
			log.Fatalf("[MRTT] -listen: %v", err)
		}
	}
	var accountProvider *accountBindingProvider
	if *maxAccounts != "" || *maxKeyFile != "" || *maxImport != "" || *providerList || *providerRemove != "" || *issueBinding {
		store, err := openMAXAccountStore(*maxAccounts, *maxKeyFile)
		if err != nil {
			log.Fatal(err)
		}
		if *maxImport != "" {
			if err := store.importAccount(*maxImport, os.Stdin); err != nil {
				log.Fatal(err)
			}
			return
		}
		if *providerList {
			accounts, err := store.listAccounts()
			if err != nil {
				log.Fatal(err)
			}
			if err := json.NewEncoder(os.Stdout).Encode(accounts); err != nil {
				log.Fatal(err)
			}
			return
		}
		if *providerRemove != "" {
			if *bindings == "" {
				log.Fatal("--provider-remove требует --turn-bindings")
			}
			if err := store.removeAccount(*bindings, *providerRemove); err != nil {
				log.Fatal(err)
			}
			return
		}
		if *issueBinding {
			issued, err := store.issueBindings(*bindings, os.Stdin)
			if err != nil {
				log.Fatal(err)
			}
			if err := json.NewEncoder(os.Stdout).Encode(issued); err != nil {
				log.Fatal(err)
			}
			return
		}
		if *bindings == "" {
			log.Fatal("[TURN] --provider-accounts-dir требует --turn-bindings")
		}
		accountProvider = newAccountBindingProvider(store)
	}
	if *bindings != "" {
		if *noWeb || *adminListen == "" {
			log.Fatal("[TURN] --turn-bindings требует HTTPS admin API")
		}
		if _, err := readBindingRegistry(*bindings); err != nil {
			log.Fatalf("[TURN] %v", err)
		}
	}
	explicitConfigDir := false
	flag.Visit(func(f *flag.Flag) {
		explicitConfigDir = explicitConfigDir || f.Name == "config-dir"
	})
	if *instance != "" {
		if !instanceNamePattern.MatchString(*instance) || !noNAT || *listenRaw != "" {
			log.Fatal("[CONFIG] --instance: имя [a-zA-Z0-9_-], требуется --no-nat, --listen-raw не поддерживается")
		}
		if !explicitConfigDir {
			*configDir = filepath.Join(*configDir, "instances", *instance)
		}
		if *iface == "" {
			*iface = "mrtt1"
		}
		if *tunAddr == "" {
			*tunAddr = "10.66.67.1/24"
		}
	}
	if err := configureRawNetwork(*iface, *tunAddr); err != nil {
		log.Fatalf("[CONFIG] %v", err)
	}
	if err := os.MkdirAll(*configDir, 0700); err != nil {
		log.Fatalf("[CONFIG] %v", err)
	}
	configLock, err := lockServerFile(filepath.Join(*configDir, ".server.lock"))
	if err != nil {
		log.Fatalf("[CONFIG] каталог конфигурации занят или недоступен: %v", err)
	}
	defer configLock.Close()
	if *legacyAccessFile != "" {
		password, err := loadOptionalSecret("", *legacyAccessFile)
		if err != nil {
			log.Fatalf("[DB] Не удалось прочитать прежний ключ: %v", err)
		}
		initDB(*configDir, "")
		if err := importLegacyAccess(password); err != nil {
			log.Fatalf("[DB] Не удалось перенести прежний ключ: %v", err)
		}
		return
	}
	netNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		log.Fatalf("[CONFIG] network namespace: %v", err)
	}
	lockPrefix := filepath.Join("/run/lock", "mrtt-"+netNS+"-")
	{
		rawLock, err := lockServerFile(lockPrefix + "tun-" + rawIfaceName)
		if err != nil {
			log.Fatalf("[CONFIG] raw-интерфейс %s занят или недоступен: %v", rawIfaceName, err)
		}
		defer rawLock.Close()
	}
	dns = *dnsFlag
	mainPasswordValue, err := loadOptionalSecret(*mainPass, *mainPassFile)
	if err != nil {
		log.Fatalf("[CONFIG] Ключ доступа: %v", err)
	}
	if *desired != "" && (!*noWeb || *listenRaw != "") {
		log.Fatal("[CONFIG] --desired требует --no-web; несовместим с --listen-raw")
	}
	if *routingTemplate != "" && *desired == "" {
		log.Fatal("[CONFIG] --routing-template требует --desired")
	}
	if *desired != "" {
		input, err := os.Stat(*desired)
		if err != nil || !input.Mode().IsRegular() {
			log.Fatal("[CONFIG] --desired должен указывать на существующий обычный файл")
		}
		if database, err := os.Stat(filepath.Join(*configDir, "passwords.json")); err == nil && os.SameFile(input, database) {
			log.Fatal("[CONFIG] --desired и база passwords.json должны быть разными файлами")
		}
	}

	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)
	log.Println("══════════════════════════════════════════")
	log.Println("   MRTT Server")
	log.Println("══════════════════════════════════════════")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(sig)

	initDB(*configDir, mainPasswordValue)
	turnBindingsPath = *bindings
	if *bindings != "" {
		if err := migrateBindingKeys(*bindings); err != nil {
			log.Printf("[TURN] Привязки по старым ссылкам не перенесены: %v", err)
		}
	}
	desiredState := desiredFile{path: *desired, templatePath: *routingTemplate}

	// Ключ диагностики (netdiag.go): без него сервер отвечает только на
	// пробы ключом пароля. Не фатально — туннель работает и так.
	if secret, err := loadOrCreateDiagSecret(*configDir); err != nil {
		log.Printf("[DIAG] Ключ диагностики недоступен: %v", err)
	} else if err := serverDiag.configure(secret); err != nil {
		log.Printf("[DIAG] Ключ диагностики: %v", err)
	}
	serverDiag.setPort("dtls", *listen)
	if *listenRaw != "" {
		serverDiag.setPort("raw", *listenRaw)
	}

	if *tuneTCP {
		enableBBR()
	}
	if noNAT {
		natType = "настроен оператором"
	}

	if removed := cleanupExpiredPasswords(); removed > 0 {
		log.Printf("[DB] Удалено истёкших паролей при старте: %d", removed)
	}
	if !noNAT {
		dbMutex.Lock()
		if err := localProxyRuntime.apply(db.LocalProxy.active()); err != nil {
			log.Printf("[LPROXY] %v", err)
		}
		dbMutex.Unlock()
	}
	if *desired != "" {
		if err := desiredState.reload(); err != nil {
			log.Fatalf("[DESIRED] %v", err)
		}
	}

	go func() {
		var ticks <-chan time.Time
		if *desired != "" {
			ticker := time.NewTicker(3 * time.Second)
			defer ticker.Stop()
			ticks = ticker.C
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticks:
				if err := desiredState.reload(); err != nil {
					log.Printf("[DESIRED] %v", err)
				}
			case s := <-sig:
				if s == syscall.SIGHUP {
					var err error
					if *desired != "" {
						err = desiredState.reload()
					} else {
						err = reloadDB()
					}
					if err != nil {
						log.Printf("[ERR] Ошибка перезагрузки паролей: %v", err)
					}
					continue
				}
				cancel()
				dbMutex.Lock()
				flushRawDeviceTrafficLocked()
				saveDB()
				dbMutex.Unlock()
				time.Sleep(2 * time.Second)
				os.Exit(0)
			}
		}
	}()

	go statsLoop(ctx, *configDir)
	go expiredPasswordJanitor(ctx, time.Minute)

	if !*noWeb {
		if *legacyProfileHTTP {
			go func() {
				mux := http.NewServeMux()
				mux.HandleFunc("/api/profile/challenge", handleAPIProfileChallenge)
				mux.HandleFunc("/api/profile/status", handleAPIProfileStatus)
				mux.HandleFunc("/api/profile/unbind", handleAPIProfileUnbind)

				log.Printf("[API] Запуск HTTP API на %s (TCP)...", *listen)
				server := &http.Server{
					Addr:              *listen,
					Handler:           http.MaxBytesHandler(mux, 64<<10),
					ReadHeaderTimeout: 5 * time.Second,
					ReadTimeout:       10 * time.Second,
					WriteTimeout:      10 * time.Second,
					IdleTimeout:       30 * time.Second,
					MaxHeaderBytes:    16 << 10,
				}
				if err := server.ListenAndServe(); err != nil {
					log.Printf("[API] [ERR] Ошибка запуска HTTP API: %v", err)
				}
			}()
		}

		if *adminListen != "" {
			tokenBytes, tokenErr := os.ReadFile(*adminTokenFile)
			if tokenErr != nil || strings.TrimSpace(string(tokenBytes)) == "" {
				log.Fatalf("[ADMIN API] токен: %v", tokenErr)
			}
			if *adminCert == "" || *adminKey == "" {
				log.Fatal("[ADMIN API] нужны -admin-cert и -admin-key")
			}
			setAdminAPIToken(strings.TrimSpace(string(tokenBytes)))
			certificate, err := tls.LoadX509KeyPair(*adminCert, *adminKey)
			if err != nil {
				log.Fatalf("[ADMIN API] сертификат: %v", err)
			}
			listener, err := net.Listen("tcp", *adminListen)
			if err != nil {
				log.Fatalf("[ADMIN API] не удалось открыть порт: %v", err)
			}
			go func() {
				mux := http.NewServeMux()
				registerAdminAPIRoutes(mux)
				mux.HandleFunc("/api/profile/challenge", handleAPIProfileChallenge)
				mux.HandleFunc("/api/profile/status", handleAPIProfileStatus)
				mux.HandleFunc("/api/profile/unbind", handleAPIProfileUnbind)
				if *bindings != "" {
					mux.HandleFunc("/api/turn-binding", turnBindingHandler(*bindings, accountProvider))
				}
				server := &http.Server{
					Addr:              *adminListen,
					Handler:           http.MaxBytesHandler(mux, 64<<10),
					ReadHeaderTimeout: 5 * time.Second,
					ReadTimeout:       10 * time.Second,
					WriteTimeout:      35 * time.Second,
					IdleTimeout:       30 * time.Second,
					MaxHeaderBytes:    16 << 10,
					TLSConfig: &tls.Config{
						MinVersion:   tls.VersionTLS12,
						Certificates: []tls.Certificate{certificate},
					},
				}
				log.Printf("[ADMIN API] HTTPS на %s", *adminListen)
				if err := server.ServeTLS(listener, "", ""); err != nil {
					log.Printf("[ADMIN API] [ERR] %v", err)
				}
			}()
		}
	}

	cert, certErr := selfsign.GenerateSelfSigned()
	if certErr != nil {
		log.Fatalf("[DTLS] Не удалось создать сертификат: %v", certErr)
	}

	wrapListener, err := listenWrapped("dtls", addr, serverWrapKeys)
	if err != nil {
		log.Fatalf("[WRAP] %v", err)
	}

	context.AfterFunc(ctx, func() { wrapListener.Close() })

	log.Printf("   MRTT UDP: %s (DTLS-SRTP / WRAP-SRTP)", wrapListener.Addr())
	log.Printf("   WRAP: password HKDF + RTP AEAD | keys: %d", serverWrapKeys.Count())

	var wg sync.WaitGroup

	// Raw-IP (без WireGuard) листенер — свой TUN/NAT/подсеть. Полностью
	// опционально: если флаг не передан, ничего не создаётся и не трогает
	// существующие WG-пути (56000/-listen-direct).
	var router *rawRouter
	{
		routeLock, err := lockServerFile(lockPrefix + "tun-routes")
		if err != nil {
			log.Fatalf("[RAW] блокировка настройки подсети: %v", err)
		}
		router, err = newRawRouter()
		routeLock.Close()
		if err != nil {
			log.Fatalf("[RAW] %v", err)
		}
		defer router.file.Close()
		if *instance == "" {
			// Cascade exits route raw clients by their config; a panel instance routes on its own.
			exitsFile = filepath.Join(*configDir, "exits.json")
			syncExitRules()
			go runExitRules(ctx)
		}
	}
	if *listenRaw != "" && *listenRaw != *listen {
		rawAddr, err := net.ResolveUDPAddr("udp", *listenRaw)
		if err != nil {
			log.Fatalf("[RAW] адрес: %v", err)
		}
		rawWrapListener, err := listenWrapped("raw", rawAddr, serverWrapKeys)
		if err != nil {
			log.Fatalf("[RAW] %v", err)
		}
		context.AfterFunc(ctx, func() { rawWrapListener.Close() })
		log.Printf("   RAW (без DTLS): %s", rawWrapListener.Addr())

		go func() {
			for {
				pc, remoteAddr, acceptErr := rawWrapListener.Accept()
				if acceptErr != nil {
					select {
					case <-ctx.Done():
						return
					default:
					}
					continue
				}
				wg.Add(1)
				go func(pc net.PacketConn, addr net.Addr) {
					defer wg.Done()
					nativeConnection(ctx, pc, addr, tls.Certificate{}, router)
				}(pc, remoteAddr)
			}
		}()
	}

	log.Println("[SERVER] Готов")
	for {
		packet, peer, err := wrapListener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				wg.Wait()
				return
			}
			continue
		}
		wg.Go(func() { nativeConnection(ctx, packet, peer, cert, router) })
	}
}

var instanceNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
var ifaceNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,15}$`)

// configureRawNetwork applies --iface/--tun-addr to the raw TUN used by --native-only,
// so several panel instances on one host get their own interface and subnet.
func configureRawNetwork(iface, cidr string) error {
	if iface != "" {
		if !ifaceNamePattern.MatchString(iface) {
			return fmt.Errorf("недопустимое имя интерфейса %q", iface)
		}
		rawIfaceName = iface
	}
	if cidr == "" {
		return nil
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() < 16 || prefix.Bits() > 24 ||
		prefix.Addr() == prefix.Masked().Addr() || prefix.Addr().As4()[3] == 255 {
		return fmt.Errorf("--tun-addr: нужен адрес хоста IPv4 в подсети от /16 до /24")
	}
	rawServerAddr = prefix.Addr().String()
	rawServerCIDR = prefix.String()
	rawSubnet = prefix.Masked()
	return nil
}

// lockServerFileWait retries a busy lock: the other holder (binding CLI,
// another admin request) keeps it only for a short file update.
func lockServerFileWait(path string, wait time.Duration) (*os.File, error) {
	deadline := time.Now().Add(wait)
	for {
		file, err := lockServerFile(path)
		if !errors.Is(err, unix.EWOULDBLOCK) || time.Now().After(deadline) {
			return file, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func lockServerFile(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}
