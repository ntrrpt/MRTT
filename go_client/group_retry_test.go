package main

import (
	"testing"
	"time"
)

func TestWorkerRetryDelay(t *testing.T) {
	cases := []struct {
		attempt int
		base    time.Duration
	}{
		{0, 500 * time.Millisecond},
		{1, 500 * time.Millisecond},
		{2, time.Second},
		{3, 2 * time.Second},
		{5, 8 * time.Second},
		{50, 8 * time.Second},
	}
	for _, c := range cases {
		for i := 0; i < 20; i++ {
			d := workerRetryDelay(c.attempt)
			if d < c.base || d >= c.base+500*time.Millisecond {
				t.Fatalf("attempt %d: delay %v, want [%v, %v)", c.attempt, d, c.base, c.base+500*time.Millisecond)
			}
		}
	}
}

func TestQuotaRetryDelay(t *testing.T) {
	cases := []struct {
		streak int
		base   time.Duration
	}{
		{0, 2 * time.Second},
		{1, 2 * time.Second},
		{2, 4 * time.Second},
		{3, 8 * time.Second},
		{4, 16 * time.Second},
		{5, 30 * time.Second},
		{20, 30 * time.Second},
	}
	for _, c := range cases {
		for i := 0; i < 20; i++ {
			d := quotaRetryDelay(c.streak)
			if d < c.base || d >= c.base+time.Second {
				t.Fatalf("streak %d: delay %v, want [%v, %v)", c.streak, d, c.base, c.base+time.Second)
			}
		}
	}
}

func TestGroupCredsRetryAllowed(t *testing.T) {
	// Первый запуск: три попытки, потом группа сдаётся и туннель сообщает ошибку.
	for failures, want := range []bool{true, true, true, false, false} {
		if got := groupCredsRetryAllowed(failures, false); got != want {
			t.Fatalf("cold start, failures=%d: retry=%v, want %v", failures, got, want)
		}
	}
	// Туннель уже работал (другая группа получила креды): пробуем всегда.
	for _, failures := range []int{1, 3, 10, 1000} {
		if !groupCredsRetryAllowed(failures, true) {
			t.Fatalf("running tunnel, failures=%d: group gave up", failures)
		}
	}
}

func TestSlowTurnRetryKeepsWorker(t *testing.T) {
	for _, text := range []string{
		"turn allocate: error 508: cannot create socket",
		"vk api error 29: rate limit reached",
	} {
		if !isSlowTurnRetry(text) {
			t.Fatalf("%q must be retried slowly, not end the worker", text)
		}
	}
	if isSlowTurnRetry("turn квота: error 486") {
		t.Fatal("quota has its own retry")
	}
	for attempt, base := range map[int]time.Duration{1: 5 * time.Second, 2: 10 * time.Second, 4: 40 * time.Second, 9: 60 * time.Second} {
		if d := slowTurnRetryDelay(attempt); d < base || d >= base+time.Second {
			t.Fatalf("attempt %d: delay %v, want [%v, %v)", attempt, d, base, base+time.Second)
		}
	}
}

func TestQuotaCredsRefreshDue(t *testing.T) {
	long, short := 5*time.Minute, 30*time.Second
	cases := []struct {
		name                               string
		streak, mode, active, stuck, group int
		since                              time.Duration
		want                               bool
	}{
		{"hash: second quota", 2, quotaModeHash, 5, 1, 10, short, true},
		{"hash: first quota", 1, quotaModeHash, 0, 1, 10, long, false},
		// Лог: аккаунт VK, 9 потоков, «Лимит TURN. Сейчас активно 2».
		{"account: stuck on 2 of 9", 3, quotaModeAccount, 2, 7, 9, long, true},
		{"account: refreshed recently", 3, quotaModeAccount, 2, 7, 9, short, false},
		{"account: one worker on quota", 5, quotaModeAccount, 8, 1, 9, long, false},
		{"account: none alive", 2, quotaModeAccount, 0, 9, 9, short, true},
		// Две группы: первая жива целиком, вторая вся на квоте.
		{"account: second group stuck", 3, quotaModeAccount, 10, 10, 10, long, true},
		{"vk binding: stuck on 1 of 10", 4, quotaModeVKBinding, 1, 9, 10, long, true},
		{"max binding: server shares quota", 6, quotaModeMAXBinding, 1, 9, 10, long, false},
		{"max binding: nothing alive", 2, quotaModeMAXBinding, 0, 10, 10, short, true},
	}
	for _, c := range cases {
		if got := quotaCredsRefreshDue(c.streak, c.mode, c.active, c.stuck, c.group, c.since); got != c.want {
			t.Fatalf("%s: refresh=%v, want %v", c.name, got, c.want)
		}
	}
}

func TestGroupCredsGiveUpOnlyWhenAllGroupsExhausted(t *testing.T) {
	late := credsStartWindow
	cases := []struct {
		exhausted, total, inFlight int32
		since                      time.Duration
		want                       bool
	}{
		{1, 2, 0, late, false},             // вторая группа ещё ждёт ответ провайдера
		{2, 2, 0, late, true},              // все исчерпали попытки, срок старта вышел
		{2, 2, 0, 10 * time.Second, false}, // у первой ещё может идти удачная попытка
		{2, 2, 1, late, false},             // соседняя группа прямо сейчас ждёт ответа
		{1, 1, 0, late, true},
		{1, 0, 0, late, true}, // счётчик не задан: прежнее поведение одной группы
		{0, 3, 0, late, false},
	}
	for _, c := range cases {
		if got := groupCredsGiveUp(c.exhausted, c.total, c.inFlight, c.since); got != c.want {
			t.Fatalf("groupCredsGiveUp(%d, %d, %d, %v) = %v, want %v", c.exhausted, c.total, c.inFlight, c.since, got, c.want)
		}
	}
}

// A request counted before the decision blocks the give-up, and after the
// decision no group can start a new request.
func TestCredsCoordinatorOrdersRequestAndGiveUp(t *testing.T) {
	saved := [4]int64{int64(credsGroupsTotal.Load()), int64(credsGroupsExhausted.Load()),
		int64(credsInFlight.Load()), credsStartedAt.Load()}
	savedGaveUp := credsGaveUp.Load()
	defer func() {
		credsGroupsTotal.Store(int32(saved[0]))
		credsGroupsExhausted.Store(int32(saved[1]))
		credsInFlight.Store(int32(saved[2]))
		credsStartedAt.Store(saved[3])
		credsGaveUp.Store(savedGaveUp)
	}()
	credsGaveUp.Store(false)
	credsInFlight.Store(0)
	credsGroupsTotal.Store(2)
	credsGroupsExhausted.Store(2)
	credsStartedAt.Store(time.Now().Add(-time.Minute).UnixMilli())

	if !credsBeginRequest() {
		t.Fatal("request refused before any decision")
	}
	if credsDecideGiveUp() {
		t.Fatal("gave up while a request was in flight")
	}
	credsInFlight.Add(-1)
	if !credsDecideGiveUp() {
		t.Fatal("did not give up with all groups exhausted and none in flight")
	}
	if credsBeginRequest() {
		t.Fatal("request started after the shared decision")
	}
}
