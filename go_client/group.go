package main

import (
	"context"
	"errors"
	"log"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// 10 потоков на один звонок VK или набор TURN MAX.
const workersPerGroup = 10
const maxVKHashes = 10

func workerGroupSizes(workers, hashCount, limit int) []int {
	workers = min(limit, max(workers, hashCount))
	groups := max(hashCount, (workers+workersPerGroup-1)/workersPerGroup)
	sizes := make([]int, groups)
	for i := range sizes {
		sizes[i] = workers / groups
		if i < workers%groups {
			sizes[i]++
		}
	}
	return sizes
}

const allocateGateInterval = 100 * time.Millisecond

// quotaRetryDelay — пауза после «Allocation Quota Reached» (486). Раньше
// было 30-60 с с первого же раза: при массовом переподключении (сервер
// вернулся, сменилась сеть) один поток, наткнувшийся на квоту, выпадал на
// полминуты, хотя слоты освобождаются за секунды. Теперь 2 → 4 → 8 → 16 →
// 30 с плюс разброс; со второго раза берутся свежие креды.
func quotaRetryDelay(streak int) time.Duration {
	if streak < 1 {
		streak = 1
	}
	d := 2 * time.Second
	for i := 1; i < streak && d < 30*time.Second; i++ {
		d *= 2
	}
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d + time.Duration(rand.Intn(1000))*time.Millisecond
}

// workerRetryDelay — пауза перед повтором упавшего потока: 0,5 с с
// удвоением до 8 с плюс разброс, чтобы потоки не ломились разом. Раньше
// было 5-15 с на любую ошибку, и поток, споткнувшийся на старте, выпадал
// из набора на десяток секунд.
func workerRetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := 500 * time.Millisecond
	for i := 1; i < attempt && d < 8*time.Second; i++ {
		d *= 2
	}
	if d > 8*time.Second {
		d = 8 * time.Second
	}
	return d + time.Duration(rand.Intn(500))*time.Millisecond
}

// groupCredsRetryAllowed — повторять ли запрос кредов группы. Пока ни одна
// группа не получила креды (первый запуск), даём 3 попытки, чтобы неверная
// привязка или мёртвый сервер давали ошибку, а не вечное ожидание. Если
// туннель уже работал, группа пробует, пока её не остановят.
func groupCredsRetryAllowed(failures int, anyGroupReady bool) bool {
	return anyGroupReady || failures < 3
}

// credsGroupsTotal / credsGroupsExhausted — сколько групп запущено и сколько
// из них исчерпали стартовые попытки кредов. Группа сдаётся только когда
// сдались все: иначе быстрые отказы первой группы гасили её навсегда, пока
// вторая ещё ждала медленный, но успешный ответ провайдера.
var credsGroupsTotal, credsGroupsExhausted atomic.Int32

// credsStartedAt — когда клиент запустил группы (unix ms).
var credsStartedAt atomic.Int64

// credsStartWindow — общий срок старта: пока он не вышел, группа не сдаётся,
// даже если все исчерпали попытки. Иначе последняя сдавшаяся группа уходила,
// пока у другой ещё шла (и удавалась) следующая попытка.
const credsStartWindow = 45 * time.Second

// credsInFlight — сколько групп прямо сейчас ждут ответа на запрос кредов.
var credsInFlight atomic.Int32

// credsGaveUp — общее решение сдаться: принимает его одна группа, остальные
// следуют ему, а не запускают после этого ещё один запрос. Иначе поздний
// успех одной группы оставлял клиента с одной группой из нескольких.
var credsGaveUp atomic.Bool

// credsCoordMu связывает проверку общего решения с учётом нового запроса и
// само решение: иначе группа, прочитавшая «не сдались», могла начать запрос
// уже после того, как другая сдалась, увидев ноль запросов в полёте.
var credsCoordMu sync.Mutex

var errCredsGaveUp = errors.New("группы TURN уже сдались")

// credsBeginRequest учитывает запрос кредов, если группы ещё не сдались.
func credsBeginRequest() bool {
	credsCoordMu.Lock()
	defer credsCoordMu.Unlock()
	if credsGaveUp.Load() {
		return false
	}
	credsInFlight.Add(1)
	return true
}

// credsDecideGiveUp принимает общее решение сдаться под тем же замком.
func credsDecideGiveUp() bool {
	credsCoordMu.Lock()
	defer credsCoordMu.Unlock()
	if credsGaveUp.Load() || groupCredsGiveUp(credsGroupsExhausted.Load(), credsGroupsTotal.Load(),
		credsInFlight.Load(), time.Since(time.UnixMilli(credsStartedAt.Load()))) {
		credsGaveUp.Store(true)
		return true
	}
	return false
}

// groupCredsGiveUp — сдаться ли группе: все группы исчерпали стартовые
// попытки, ни одна не ждёт ответа провайдера и общий срок старта вышел.
func groupCredsGiveUp(exhausted, total, inFlight int32, sinceStart time.Duration) bool {
	return exhausted >= max(total, 1) && inFlight == 0 && sinceStart >= credsStartWindow
}

// credsWindowRestart — после паузы (Doze) срок старта отсчитывается заново:
// время сна телефона не попытки.
func credsWindowRestart() {
	credsStartedAt.Store(time.Now().UnixMilli())
}

// groupCredsRetryDelay — 2 → 4 → 8 → 16 → 30 с плюс разброс.
func groupCredsRetryDelay(failures int) time.Duration {
	return quotaRetryDelay(failures)
}

// isSlowTurnRetry — временные отказы TURN/VK, после которых стоит подождать
// подольше, но не бросать поток.
func isSlowTurnRetry(errLower string) bool {
	return strings.Contains(errLower, "error 29") || strings.Contains(errLower, "cannot create socket")
}

// slowTurnRetryDelay — 5 → 10 → 20 → 40 → 60 с плюс разброс.
func slowTurnRetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := 5 * time.Second
	for i := 1; i < attempt && d < 60*time.Second; i++ {
		d *= 2
	}
	if d > 60*time.Second {
		d = 60 * time.Second
	}
	return d + time.Duration(rand.Intn(1000))*time.Millisecond
}

// Режимы, по которым решается обновление кредов при квоте TURN.
const (
	quotaModeHash       = iota // хеш звонка: креды дешёвые
	quotaModeAccount           // свой аккаунт VK/MAX: креды выдаёт приложение
	quotaModeVKBinding         // серверная привязка VK
	quotaModeMAXBinding        // серверная привязка MAX: квоту делит сервер
)

func quotaRefreshMode() int {
	switch {
	case activeTurnBinding != nil && activeTurnBinding.provider == "max":
		return quotaModeMAXBinding
	case activeTurnBinding != nil:
		return quotaModeVKBinding
	case getVkAuthMode() == "account":
		return quotaModeAccount
	default:
		return quotaModeHash
	}
}

// quotaCredsRefreshDue — брать ли свежие креды после «Allocation Quota
// Reached» (486). Квота TURN считается по имени пользователя, а allocation
// потоков, умерших без связи (сон, смена сети), висят у VK до истечения
// срока — до 10 минут. Раньше в режиме аккаунта креды не обновлялись вовсе,
// а с серверной привязкой — только когда не осталось ни одного живого
// потока, и туннель надолго оставался на 1-2 потоках («Лимит TURN. Сейчас
// активно 2»). Теперь, если квота держится у половины потоков группы и
// больше, креды обновляются (в режиме аккаунта и привязки VK — не чаще
// раза в 2 минуты: это новый вход в звонок). active — живые потоки всего
// клиента, stuck — потоки этой группы, упёршиеся в квоту.
func quotaCredsRefreshDue(streak, mode, active, stuck, groupWorkers int, sinceLast time.Duration) bool {
	switch mode {
	case quotaModeHash:
		return streak >= 2
	case quotaModeMAXBinding:
		// MAX делит квоту между устройствами на сервере (fair_workers).
		return streak >= 2 && active == 0
	default:
		if active == 0 {
			return streak >= 2
		}
		return streak >= 3 && stuck*2 >= max(1, groupWorkers) && sinceLast >= 2*time.Minute
	}
}

// WorkerGroup:
// Запускает 9 потоков с одними кредами. Ротации нет — работает до смерти воркеров.
func WorkerGroup(
	ctx context.Context,
	groupID int,
	hashIndex int,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	localPort string,
	getConfig bool,
	configCh chan<- string,
	workerIDs []int,
	pauseFlag *int32,
	deviceID, password string,
	stats *Stats,
	waitReady <-chan struct{},
	signalReady chan<- struct{},
) {
	// Каскадный запуск: ждем свою очередь
	if waitReady != nil {
		log.Printf("[ГРУППА #%d] Ожидание сигнала от предыдущей группы...", groupID)
		select {
		case <-waitReady:
		case <-time.After(1500 * time.Millisecond):
		case <-ctx.Done():
			return
		}
	}

	var configSent int32
	if !getConfig {
		configSent = 1
	}
	if activeTurnBinding != nil && activeTurnBinding.provider == "max" && groupID == 1 && activeTurnBinding.workers.demand > 0 {
		go activeTurnBinding.watchWorkerBudget(ctx, stats)
	}

	// Doze-mode пауза
	paused := false
	for atomic.LoadInt32(pauseFlag) != 0 {
		if ctx.Err() != nil {
			return
		}
		paused = true
		time.Sleep(1 * time.Second)
	}
	if paused {
		credsWindowRestart()
	}

	hash := tp.Hashes[hashIndex%len(tp.Hashes)]
	if hash == "personal-max" && groupID > 1 {
		// MAX выдаёт TURN на сессию звонка: каждой группе свой набор, иначе упрёмся в квоту одного набора.
		hash += "#" + strconv.Itoa(groupID)
	}
	shortHash := hash
	if len(shortHash) > 8 {
		shortHash = shortHash[:8]
	}
	log.Printf("[ГРУППА #%d] Запрос кредов (хеш: %s...)", groupID, shortHash)

	credStreamID := groupID * 100
	exhausted := false
	getGroupCreds := func() (string, string, []string, error) {
		if !credsBeginRequest() {
			return "", "", nil, errCredsGaveUp
		}
		defer credsInFlight.Add(-1)
		var (
			user, pass string
			urls       []string
			err        error
		)
		if activeTurnBinding != nil {
			user, pass, urls, err = activeTurnBinding.requestCallCredentials(ctx, false, groupID-1)
		} else {
			user, pass, urls, err = GetCreds(ctx, hash, credStreamID)
		}
		if err == nil && exhausted {
			// Успех после исчерпания: группа снова в строю, до снятия
			// отметки «в полёте», чтобы соседи не сдались по старому счёту.
			exhausted = false
			credsGroupsExhausted.Add(-1)
		}
		return user, pass, urls, err
	}
	user, pass, turnURLs, err := getGroupCreds()
	busyAttempt, failures := 0, 0
	for err != nil {
		if ctx.Err() != nil || errors.Is(err, errCredsGaveUp) {
			return
		}
		var delay time.Duration
		if errors.Is(err, errBindingBusy) {
			busyAttempt++
			if busyAttempt == 1 {
				log.Printf("[ГРУППА #%d] Выдача TURN временно занята, ждём свободного слота", groupID)
			}
			delay = workerRetryDelay(busyAttempt)
		} else {
			failures++
			log.Printf("[ГРУППА #%d] Ошибка кредов: %v", groupID, err)
			markDiagCredsFailed()
			// Раньше группа после первой же ошибки кредов завершалась навсегда:
			// если другие группы поднялись, её потоки так и не появлялись, а
			// сбой на старте (сеть после сна, MDTT, занятый VPS) гасил туннель.
			if !groupCredsRetryAllowed(failures, diagCredsReadyAt.Load() != 0) {
				if !exhausted {
					exhausted = true
					credsGroupsExhausted.Add(1)
				}
				if credsDecideGiveUp() {
					return
				}
			}
			delay = groupCredsRetryDelay(failures)
			log.Printf("[ГРУППА #%d] Повтор запроса кредов через %d с", groupID, int(delay.Seconds()))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		paused := false
		for atomic.LoadInt32(pauseFlag) != 0 && ctx.Err() == nil {
			paused = true
			time.Sleep(time.Second)
		}
		if paused {
			credsWindowRestart()
		}
		if credsGaveUp.Load() {
			return
		}
		user, pass, turnURLs, err = getGroupCreds()
	}
	creds := &Credentials{User: user, Pass: pass, TurnURLs: turnURLs, CacheStreamID: credStreamID}

	log.Printf("[ГРУППА #%d] Креды OK, TURN: %v, %d воркеров", groupID, creds.TurnURLs, len(workerIDs))
	markDiagCredsReady()

	var configRequestInFlight int32
	var wg sync.WaitGroup
	var credsMu sync.RWMutex
	var refreshMu sync.Mutex
	var lastCredRefresh atomic.Int64
	var lastQuotaRefresh atomic.Int64
	var quotaStuck atomic.Int32 // потоки группы, у которых сейчас серия отказов по квоте

	refreshCreds := func(reason string) bool {
		refreshMu.Lock()
		defer refreshMu.Unlock()

		now := time.Now().Unix()
		last := lastCredRefresh.Load()
		if last > 0 && now-last < 15 {
			return true
		}

		getStreamCache(credStreamID).invalidate(credStreamID)
		if getVkAuthMode() == "account" {
			invalidateInjectedTurnCreds(hash)
		}
		var u, p string
		var urls []string
		var refreshErr error
		if activeTurnBinding != nil {
			u, p, urls, refreshErr = activeTurnBinding.requestCallCredentials(ctx, true, groupID-1)
		} else {
			u, p, urls, refreshErr = GetCreds(ctx, hash, credStreamID)
		}
		if refreshErr != nil {
			log.Printf("[TURN] Не удалось обновить креды после %s: %v", reason, refreshErr)
			return false
		}

		credsMu.Lock()
		creds = &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: credStreamID}
		credsMu.Unlock()
		lastCredRefresh.Store(time.Now().Unix())
		if reason != "TURN quota" {
			log.Printf("[TURN] Креды обновлены после %s, TURN urls=%d", reason, len(urls))
		}
		return true
	}
	if activeTurnBinding != nil && groupID == 1 {
		// Check only a binding in use; never run an idle poller across owner accounts.
		done := make(chan struct{})
		defer close(done)
		go func() {
			ticker := time.NewTicker(10 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					refreshCreds("плановая проверка привязки")
				case <-ctx.Done():
					return
				case <-done:
					return
				}
			}
		}()
	}

	// Сигнализируем следующей группе, что мы успешно запустились (креды получены + фора)
	if signalReady != nil {
		go func() {
			delayMs := 500 + rand.Intn(250)
			time.Sleep(time.Duration(delayMs) * time.Millisecond)
			close(signalReady)
			log.Printf("[ГРУППА #%d] Успешный старт! Передача эстафеты следующей группе...", groupID)
		}()
	}

	// Общий rate-limit на TURN Allocate по всей группе: не более одной новой
	// аллокации за тик, независимо от того, сколько воркеров сейчас готовы
	// её выполнить (стартовый stagger — отдельная вещь, см. workerDelay ниже —
	// он размазывает старт горутин, но не сами ретраи Allocate внутри уже
	// запущенных). Без этого на нестабильной сети несколько воркеров всё
	// равно накладываются друг на друга и вместе выжигают VK-квоту (error
	// 486) быстрее, чем должны. См. RunSession(allocateGate) в session.go и
	// комментарий там про free-turn-proxy — тот же приём.
	var allocateGate <-chan time.Time
	if activeTurnBinding != nil {
		allocateGate = activeTurnBinding.allocateGate(ctx)
	} else {
		ticker := time.NewTicker(allocateGateInterval)
		defer ticker.Stop()
		allocateGate = ticker.C
	}

	for i, wid := range workerIDs {
		wg.Add(1)

		workerDelay := time.Duration(i) * 75 * time.Millisecond

		go func(wid int, delay time.Duration) {
			defer wg.Done()

			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-ctx.Done():
					return
				}
			}

			shouldGetConfig := getConfig
			attempt := 0
			quotaStreak := 0 // сколько раз подряд VK ответил «квота исчерпана»
			workerTransport := *tp

			turnAttempt := 0
			for {
				if ctx.Err() != nil {
					return
				}
				sessionCtx, releaseWorker := ctx, func() {}
				if activeTurnBinding != nil {
					sessionCtx, releaseWorker = activeTurnBinding.workers.acquire(ctx, wid)
				}
				if ctx.Err() != nil {
					releaseWorker()
					return
				}

				getConf := false
				if shouldGetConfig && atomic.LoadInt32(&configSent) == 0 {
					getConf = atomic.CompareAndSwapInt32(&configRequestInFlight, 0, 1)
				}
				var cc chan<- string
				var onConfigDone func(bool)
				if getConf {
					cc = configCh
					var done sync.Once
					onConfigDone = func(delivered bool) {
						done.Do(func() {
							if delivered {
								atomic.StoreInt32(&configSent, 1)
							}
							atomic.StoreInt32(&configRequestInFlight, 0)
						})
					}
				}

				credsMu.RLock()
				credsSnapshot := *creds
				credsSnapshot.TurnURLs = cloneStringSlice(creds.TurnURLs)
				credsMu.RUnlock()
				if activeTurnBinding != nil {
					if u, p, urls, leaseErr := activeTurnBinding.requestCallCredentials(sessionCtx, false, groupID-1); leaseErr == nil {
						credsSnapshot.User, credsSnapshot.Pass, credsSnapshot.TurnURLs = u, p, urls
					}
				}

				sessStarted := time.Now()
				configDelivered, sessErr := RunSession(sessionCtx, &workerTransport, peer, d, localPort,
					getConf, cc, wid, turnAttempt, &credsSnapshot, deviceID, password, stats, allocateGate, onConfigDone)
				resized := sessionCtx.Err() != nil && ctx.Err() == nil
				releaseWorker()

				quotaRetry := false
				fastRetry := false
				slowRetry := false
				if onConfigDone != nil {
					onConfigDone(configDelivered)
				}
				if resized {
					continue
				}

				if sessErr != nil {
					if ctx.Err() != nil {
						return
					}
					errStr := sessErr.Error()
					if workerTransport.NativeSRTP == "auto" && errors.Is(sessErr, errDTLSHandshake) {
						workerTransport.NativeSRTP = "wrap"
						log.Printf("[ВОРКЕР #%d] Авто: переподключение через WRAP-SRTP", wid)
						continue
					}
					errStrLower := strings.ToLower(errStr)
					fastRetry = strings.Contains(errStrLower, "broken pipe") ||
						strings.Contains(errStrLower, "connection reset by peer") ||
						strings.Contains(errStrLower, "unexpected eof")

					turnAllocAttrMissing := strings.Contains(errStrLower, "turn allocate") &&
						strings.Contains(errStrLower, "attribute not found")
					isTurnQuota := strings.Contains(errStrLower, "quota") || strings.Contains(errStr, "486")
					quotaRetry = isTurnQuota
					turnCredRefreshNeeded := !isTurnQuota && (turnAllocAttrMissing ||
						strings.Contains(errStrLower, "turn allocate auth") ||
						strings.Contains(errStrLower, "invalid credential") ||
						strings.Contains(errStrLower, "stale nonce") ||
						strings.Contains(errStrLower, "allocation mismatch") ||
						strings.Contains(errStrLower, "error 508"))

					if hint := workerErrorHint(sessErr); hint != "" {
						errStr += " | " + hint
					} else if strings.Contains(errStrLower, "rate limit") ||
						strings.Contains(errStrLower, "flood control") ||
						strings.Contains(errStrLower, "ip mismatch") ||
						strings.Contains(errStrLower, "error 29") {
						errStr += " (ошибка со стороны ВК)"
					}

					if strings.Contains(errStr, "хеш мёртв") ||
						strings.Contains(errStr, "FATAL_AUTH") {
						log.Printf("[ВОРКЕР #%d] Фатальная ошибка: %s", wid, errStr)
						return
					}

					if !isTurnQuota && !isAuthError(sessErr) && len(credsSnapshot.TurnURLs) > 1 {
						turnAttempt = (turnAttempt + 1) % len(credsSnapshot.TurnURLs)
					}
					attempt++
					if isTurnQuota {
						if activeTurnBinding != nil {
							activeTurnBinding.workers.quota.Store(true)
						}
						quotaStreak++
						if quotaStreak == 1 {
							quotaStuck.Add(1)
						}
						stats.logWorkerLimit(true)
						if quotaCredsRefreshDue(quotaStreak, quotaRefreshMode(), int(stats.ActiveConnections.Load()),
							int(quotaStuck.Load()), len(workerIDs), time.Since(time.Unix(lastQuotaRefresh.Load(), 0))) &&
							refreshCreds("TURN quota") {
							// Пауза 2 минуты — только после удачного обновления: неудачное
							// (сеть, сервер привязки) повторится на следующем отказе по квоте.
							lastQuotaRefresh.Store(time.Now().Unix())
						}
					} else if errors.Is(sessErr, errRawWorkerLimit) {
						stats.logWorkerLimit(false)
					} else if turnAllocAttrMissing {
						log.Printf("[ВОРКЕР #%d] [TURN] Allocate вернул неполный ответ, обновляем TURN-креды и повторяем (попытка %d): %s", wid, attempt, errStr)
						refreshCreds("TURN Allocate attribute-not-found")
					} else if turnCredRefreshNeeded {
						log.Printf("[ВОРКЕР #%d] [TURN] Ошибка allocation/кредов, обновляем TURN-креды и повторяем (попытка %d): %s", wid, attempt, errStr)
						refreshCreds("TURN allocation error")
					} else {
						log.Printf("[ВОРКЕР #%d] Ошибка (попытка %d): %s", wid, attempt, errStr)
					}

					// «error 29» (лимит запросов VK) и «cannot create socket» (TURN
					// 508: у relay кончились порты) — временные. Раньше поток на
					// них завершался навсегда и не возвращался до переподключения
					// всего туннеля; теперь ждёт подольше и пробует снова.
					if isSlowTurnRetry(errStrLower) {
						slowRetry = true
						if strings.Contains(errStrLower, "cannot create socket") {
							refreshCreds("TURN cannot create socket")
						}
					}
				}

				if ctx.Err() != nil {
					return
				}

				// Поток поработал и упал — это новый сбой, а не серия неудач.
				if time.Since(sessStarted) > 60*time.Second {
					attempt = 1
				}
				if !quotaRetry && quotaStreak > 0 {
					quotaStreak = 0
					quotaStuck.Add(-1)
				}
				retryDelay := workerRetryDelay(attempt)
				if quotaRetry {
					retryDelay = quotaRetryDelay(quotaStreak)
				} else if slowRetry {
					retryDelay = slowTurnRetryDelay(attempt)
				} else if fastRetry {
					retryDelay = time.Duration(1+rand.Intn(3)) * time.Second
				}
				select {
				case <-time.After(retryDelay):
				case <-ctx.Done():
					return
				}
			}
		}(wid, workerDelay)
	}

	wg.Wait()
	log.Printf("[ГРУППА #%d] Все воркеры группы завершились.", groupID)
}

// ParseHashes — парсит строку хешей
func ParseHashes(raw string) []string {
	var result []string
	seen := make(map[string]struct{})
	for _, h := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		h = normalizeVKJoinHash(h)
		if h != "" {
			if _, exists := seen[h]; exists {
				continue
			}
			seen[h] = struct{}{}
			result = append(result, h)
			if len(result) == maxVKHashes {
				break
			}
		}
	}
	return result
}

func normalizeVKJoinHash(input string) string {
	s := strings.Trim(strings.TrimSpace(input), "<>\"'")
	if s == "" {
		return ""
	}

	lower := strings.ToLower(s)
	if idx := strings.Index(lower, "/call/join/"); idx >= 0 {
		s = s[idx+len("/call/join/"):]
	} else if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return ""
	}

	if idx := strings.IndexAny(s, "?#/"); idx != -1 {
		s = s[:idx]
	}
	return strings.Trim(strings.TrimSpace(s), "/")
}

// TurnParams — конфигурация TURN
type TurnParams struct {
	// Hosts: свои TURN-адреса (-turn), заменяют хост VK по кругу между
	// сессиями — см. selectTurnTarget.
	Hosts    []string
	Port     string
	Hashes   []string
	WrapKey  []byte // Password-derived WRAP key (32 bytes), nil = disabled
	ObfsMode string // "audio" or "video" — RTP masking mode
	// NoDTLS: пропустить DTLS и идти RTP-obfs AEAD напрямую поверх TURN relay.
	// Требует сервер, который умеет принимать прямые (без DTLS) сессии на
	// отдельном порту/слушателе — см. server/main.go -listen-direct.
	NoDTLS bool
	// RawMode: raw-IP без WireGuard (см. server/main.go -listen-raw, handleConnRaw).
	// Подразумевает NoDTLS — сервер на -listen-raw DTLS не понимает.
	RawMode    bool
	NativeSRTP string
	// Transport: как подключаться к TURN-relay VK — udp или tcp (см.
	// turn_endpoint.go). На некоторых сетях (замечено на Ростелекоме) UDP до
	// TURN душится провайдером агрессивнее, чем TCP на тот же relay.
	Transport string
}

// Credentials — учетные данные TURN
type Credentials struct {
	User          string
	Pass          string
	TurnURLs      []string
	CacheStreamID int
}
