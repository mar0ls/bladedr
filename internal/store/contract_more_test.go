package store

import (
	"context"
	"testing"
	"time"
)

// More contract cases: the parts of the Store that the API and the workers depend on
// but that only the memory backend's own tests covered before. Each runs against both
// backends through runStoreContract.

func moreContractCases() []struct {
	name string
	run  func(*testing.T, context.Context, Store)
} {
	return []struct {
		name string
		run  func(*testing.T, context.Context, Store)
	}{
		{"ExportDeliveryLifecycle", contractExportDeliveryLifecycle},
		{"ExportDisabledTargetGetsNothing", contractExportDisabledTarget},
		{"UsersCRUD", contractUsers},
		{"SessionLogout", contractSessionLogout},
		{"SensorTokenRotation", contractSensorTokenRotation},
		{"AuditNewestFirstWithCursor", contractAuditPaging},
		{"Schedules", contractSchedules},
		{"Collections", contractCollections},
		{"ScansByHost", contractScans},
		{"ScanJobListAndLease", contractScanJobListAndLease},
		{"ResponseLeaseAndFailure", contractResponseLeaseAndFailure},
		{"Ping", func(t *testing.T, ctx context.Context, s Store) {
			if err := s.Ping(ctx); err != nil {
				t.Fatal(err)
			}
		}},
	}
}

// An observation queues one delivery per enabled target. A delivery is claimed by
// one worker at a time, retried no earlier than asked, parked as dead when the
// worker gives up, and only an operator's retry brings it back.
func contractExportDeliveryLifecycle(t *testing.T, ctx context.Context, s Store) {
	target := &ExportTarget{Name: "siem", Type: "webhook", Enabled: true,
		Config: map[string]string{"url": "https://siem.example/ingest"}, SecretEnc: []byte("sealed")}
	if err := s.CreateExportTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetExportTarget(ctx, target.ID)
	if err != nil || got.Config["url"] != "https://siem.example/ingest" || string(got.SecretEnc) != "sealed" || !got.Enabled {
		t.Fatalf("target round trip: %+v %v", got, err)
	}
	got.Config["url"] = "https://siem.example/v2"
	got.Name = "siem-v2"
	if err := s.UpdateExportTarget(ctx, got); err != nil {
		t.Fatal(err)
	}
	if list, err := s.ListExportTargets(ctx); err != nil || len(list) != 1 || list[0].Name != "siem-v2" || list[0].Config["url"] != "https://siem.example/v2" {
		t.Fatalf("list after update: %+v %v", list, err)
	}

	h := mustHost(t, ctx, s)
	now := time.Now().UTC()
	obs := mustObs(t, ctx, s, h.ID, "export-1", now)

	soon := time.Now().UTC().Add(5 * time.Second)
	d, err := s.ClaimExportDelivery(ctx, "w1", soon, time.Minute)
	if err != nil {
		t.Fatalf("no delivery queued for an enabled target: %v", err)
	}
	if d.TargetID != target.ID || d.ObservationID != obs.ID || d.Attempts != 1 || d.Status != DeliveryDelivering {
		t.Fatalf("claimed delivery: %+v", d)
	}
	if _, err := s.ClaimExportDelivery(ctx, "w2", soon, time.Minute); err == nil {
		t.Fatal("a delivery under lease was claimed twice")
	}
	if err := s.RenewExportDeliveryLease(ctx, d.ID, "w2", soon.Add(time.Hour)); err == nil {
		t.Fatal("another worker renewed the lease")
	}
	if err := s.RenewExportDeliveryLease(ctx, d.ID, "w1", soon.Add(time.Hour)); err != nil {
		t.Fatalf("owner could not renew: %v", err)
	}

	retryAt := soon.Add(time.Hour)
	if err := s.FailExportDelivery(ctx, d.ID, "w1", "HTTP 503", retryAt, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimExportDelivery(ctx, "w1", soon, time.Minute); err == nil {
		t.Fatal("a failed delivery was retried before its retry time")
	}
	d, err = s.ClaimExportDelivery(ctx, "w1", retryAt.Add(time.Second), time.Minute)
	if err != nil || d.Attempts != 2 {
		t.Fatalf("retry claim: %+v %v", d, err)
	}
	if err := s.FailExportDelivery(ctx, d.ID, "w1", "HTTP 401", retryAt, true); err != nil {
		t.Fatal(err)
	}
	dead, err := s.ListDeadExportDeliveries(ctx, 10)
	if err != nil || len(dead) != 1 || dead[0].ID != d.ID || dead[0].LastError != "HTTP 401" {
		t.Fatalf("dead letters: %+v %v", dead, err)
	}
	if _, err := s.ClaimExportDelivery(ctx, "w1", retryAt.Add(24*time.Hour), time.Minute); err == nil {
		t.Fatal("a dead delivery was claimed")
	}

	if err := s.RetryExportDelivery(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.RetryExportDelivery(ctx, d.ID); err == nil {
		t.Fatal("retried a delivery that is not dead")
	}
	d, err = s.ClaimExportDelivery(ctx, "w3", time.Now().UTC().Add(5*time.Second), time.Minute)
	if err != nil || d.Attempts != 1 {
		t.Fatalf("operator retry did not requeue with a fresh attempt count: %+v %v", d, err)
	}
	if err := s.CompleteExportDelivery(ctx, d.ID, "w1"); err == nil {
		t.Fatal("a worker that does not hold the lease completed the delivery")
	}
	if err := s.CompleteExportDelivery(ctx, d.ID, "w3"); err != nil {
		t.Fatal(err)
	}
	if dead, _ := s.ListDeadExportDeliveries(ctx, 10); len(dead) != 0 {
		t.Fatalf("sent delivery still listed as dead: %+v", dead)
	}
	if _, err := s.ClaimExportDelivery(ctx, "w1", time.Now().UTC().Add(time.Hour), time.Minute); err == nil {
		t.Fatal("a sent delivery was claimed again")
	}

	if err := s.DeleteExportTarget(ctx, target.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetExportTarget(ctx, target.ID); err == nil {
		t.Fatal("deleted target still readable")
	}
	if err := s.DeleteExportTarget(ctx, target.ID); err == nil {
		t.Fatal("deleting a missing target succeeded")
	}
}

// A disabled target receives nothing, and disabling it holds what was queued.
func contractExportDisabledTarget(t *testing.T, ctx context.Context, s Store) {
	off := &ExportTarget{Name: "off", Type: "webhook", Enabled: false, Config: map[string]string{"url": "https://x.example"}}
	if err := s.CreateExportTarget(ctx, off); err != nil {
		t.Fatal(err)
	}
	h := mustHost(t, ctx, s)
	mustObs(t, ctx, s, h.ID, "export-off", time.Now().UTC())
	if d, err := s.ClaimExportDelivery(ctx, "w", time.Now().UTC().Add(time.Hour), time.Minute); err == nil {
		t.Fatalf("delivery for a disabled target: %+v", d)
	}

	on := &ExportTarget{Name: "on", Type: "webhook", Enabled: true, Config: map[string]string{"url": "https://y.example"}}
	if err := s.CreateExportTarget(ctx, on); err != nil {
		t.Fatal(err)
	}
	mustObs(t, ctx, s, h.ID, "export-on", time.Now().UTC())
	on.Enabled = false
	if err := s.UpdateExportTarget(ctx, on); err != nil {
		t.Fatal(err)
	}
	if d, err := s.ClaimExportDelivery(ctx, "w", time.Now().UTC().Add(time.Hour), time.Minute); err == nil {
		t.Fatalf("delivery claimed for a target disabled after queueing: %+v", d)
	}
}

func contractUsers(t *testing.T, ctx context.Context, s Store) {
	alice := &User{Username: "alice", PasswordHash: "h1", Role: "operator", MustChangePassword: true}
	if err := s.CreateUser(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(ctx, &User{Username: "alice", PasswordHash: "h2", Role: "viewer"}); err == nil {
		t.Fatal("a second user with the same name was created")
	}
	if err := s.CreateUser(ctx, &User{Username: "bob", PasswordHash: "h3", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.CountUsers(ctx); err != nil || n != 2 {
		t.Fatalf("count = %d, %v", n, err)
	}
	byName, err := s.GetUserByName(ctx, "alice")
	if err != nil || byName.ID != alice.ID || byName.Role != "operator" || !byName.MustChangePassword {
		t.Fatalf("by name: %+v %v", byName, err)
	}
	byName.Role, byName.Disabled, byName.MFAEnabled, byName.MFASecretEnc = "admin", true, true, []byte("mfa")
	byName.PasswordHash, byName.MustChangePassword = "h9", false
	if err := s.UpdateUser(ctx, byName); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetUser(ctx, alice.ID)
	if err != nil || got.Role != "admin" || !got.Disabled || !got.MFAEnabled || string(got.MFASecretEnc) != "mfa" ||
		got.PasswordHash != "h9" || got.MustChangePassword {
		t.Fatalf("update not persisted: %+v %v", got, err)
	}
	list, err := s.ListUsers(ctx)
	if err != nil || len(list) != 2 || list[0].Username != "alice" || list[1].Username != "bob" {
		t.Fatalf("list (by name): %+v %v", list, err)
	}
	if err := s.DeleteUser(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetUser(ctx, alice.ID); err == nil {
		t.Fatal("deleted user still readable")
	}
	if _, err := s.GetUserByName(ctx, "alice"); err == nil {
		t.Fatal("deleted user still found by name")
	}
}

func contractSessionLogout(t *testing.T, ctx context.Context, s Store) {
	u := &User{Username: "carol", PasswordHash: "h", Role: "viewer"}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, &Session{TokenHash: "sess-1", UserID: u.ID, ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.SessionUser(ctx, "sess-1"); err != nil || got.ID != u.ID {
		t.Fatalf("session user: %+v %v", got, err)
	}
	if err := s.DeleteSession(ctx, "sess-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionUser(ctx, "sess-1"); err == nil {
		t.Fatal("a deleted session still authenticates")
	}
}

// Redeploying a sensor mints a token and revokes every other one; disabling revokes
// them all. The list shows revoked tokens too, newest first.
func contractSensorTokenRotation(t *testing.T, ctx context.Context, s Store) {
	h := mustHost(t, ctx, s)
	other := &Host{Hostname: "other", PrimaryIP: "10.0.0.9", SSHPort: 22, Mode: ModeScanOnly, Status: StatusPending}
	if err := s.CreateHost(ctx, other); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(time.Hour)
	var ids []string
	for _, digest := range []string{"old", "new"} {
		tok := &SensorToken{HostID: h.ID, TokenHash: digest, ExpiresAt: &expires}
		if err := s.CreateSensorToken(ctx, tok); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, tok.ID)
		time.Sleep(5 * time.Millisecond) // distinct CreatedAt for the ordering check
	}
	foreign := &SensorToken{HostID: other.ID, TokenHash: "foreign", ExpiresAt: &expires}
	if err := s.CreateSensorToken(ctx, foreign); err != nil {
		t.Fatal(err)
	}

	if err := s.RevokeOtherSensorTokens(ctx, h.ID, ids[1]); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.SensorTokenValid(ctx, h.ID, "old"); ok {
		t.Error("superseded token still valid")
	}
	if ok, _ := s.SensorTokenValid(ctx, h.ID, "new"); !ok {
		t.Error("the kept token was revoked")
	}
	if ok, _ := s.SensorTokenValid(ctx, other.ID, "foreign"); !ok {
		t.Error("rotation on one host revoked another host's token")
	}
	list, err := s.ListSensorTokens(ctx, h.ID)
	if err != nil || len(list) != 2 || list[0].ID != ids[1] || list[0].RevokedAt != nil || list[1].RevokedAt == nil {
		t.Fatalf("token list: %+v %v", list, err)
	}

	if err := s.RevokeSensorTokens(ctx, h.ID); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.SensorTokenValid(ctx, h.ID, "new"); ok {
		t.Error("token valid after the host's sensor was disabled")
	}
	if ok, _ := s.SensorTokenValid(ctx, other.ID, "foreign"); !ok {
		t.Error("disabling one host's sensor revoked another host's token")
	}
}

// The audit log pages newest first, and a cursor continues strictly after the last
// row seen, also when two events share a timestamp.
func contractAuditPaging(t *testing.T, ctx context.Context, s Store) {
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	times := []time.Time{base, base.Add(time.Second), base.Add(2 * time.Second), base.Add(2 * time.Second), base.Add(3 * time.Second)}
	for i, at := range times {
		e := &AuditEvent{Time: at, Actor: "admin", ActorIP: "127.0.0.1", Action: "test", Target: string(rune('a' + i)), Result: "ok"}
		if err := s.AppendAudit(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	all, err := s.ListAudit(ctx, 0)
	if err != nil || len(all) != 5 {
		t.Fatalf("all: %d %v", len(all), err)
	}
	for i := 1; i < len(all); i++ {
		if all[i].Time.After(all[i-1].Time) {
			t.Fatalf("not newest first at %d: %v after %v", i, all[i].Time, all[i-1].Time)
		}
	}
	if all[0].Target != "e" || all[4].Target != "a" {
		t.Fatalf("order: first %q last %q", all[0].Target, all[4].Target)
	}

	seen := map[string]bool{}
	var cursor *AuditEvent
	for range 5 {
		f := AuditFilter{Limit: 2}
		if cursor != nil {
			f.BeforeTime, f.BeforeID = cursor.Time, cursor.ID
		}
		rows, err := s.ListAuditPage(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			if seen[r.ID] {
				t.Fatalf("event %s returned on two pages", r.Target)
			}
			seen[r.ID] = true
		}
		cursor = rows[len(rows)-1]
	}
	if len(seen) != 5 {
		t.Fatalf("paging returned %d of 5 events", len(seen))
	}
}

func contractSchedules(t *testing.T, ctx context.Context, s Store) {
	h := mustHost(t, ctx, s)
	next := time.Now().UTC().Truncate(time.Second).Add(time.Hour)
	sc := &Schedule{Name: "hourly", HostID: h.ID, IntervalS: 3600, Enabled: true, NextRun: next}
	if err := s.CreateSchedule(ctx, sc); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSchedule(ctx, sc.ID)
	if err != nil || got.HostID != h.ID || got.IntervalS != 3600 || !got.Enabled || !got.NextRun.Equal(next) || got.LastRun != nil {
		t.Fatalf("schedule round trip: %+v %v", got, err)
	}
	ran := next
	got.LastRun, got.NextRun, got.Enabled, got.IntervalS = &ran, next.Add(2*time.Hour), false, 7200
	if err := s.UpdateSchedule(ctx, got); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListSchedules(ctx)
	if err != nil || len(list) != 1 || list[0].Enabled || list[0].IntervalS != 7200 || list[0].LastRun == nil ||
		!list[0].LastRun.Equal(ran) || !list[0].NextRun.Equal(next.Add(2*time.Hour)) {
		t.Fatalf("schedule after update: %+v %v", list, err)
	}
	if err := s.DeleteSchedule(ctx, sc.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSchedule(ctx, sc.ID); err == nil {
		t.Fatal("deleted schedule still readable")
	}
}

func contractCollections(t *testing.T, ctx context.Context, s Store) {
	a := mustHost(t, ctx, s)
	b := &Host{Hostname: "b", PrimaryIP: "10.0.0.2", SSHPort: 22, Mode: ModeScanOnly, Status: StatusPending,
		Tags: map[string]string{"env": "prod", "team": "web"}}
	if err := s.CreateHost(ctx, b); err != nil {
		t.Fatal(err)
	}

	static := &Collection{Name: "picked", Description: "by hand"}
	if err := s.CreateCollection(ctx, static); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{a.ID, b.ID} {
		if err := s.AddCollectionMember(ctx, static.ID, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RemoveCollectionMember(ctx, static.ID, b.ID); err != nil {
		t.Fatal(err)
	}
	if hosts, err := s.CollectionHosts(ctx, static.ID); err != nil || len(hosts) != 1 || hosts[0].ID != a.ID {
		t.Fatalf("static members: %+v %v", hosts, err)
	}

	dynamic := &Collection{Name: "prod", Dynamic: true, MatchTags: map[string]string{"env": "prod"}}
	if err := s.CreateCollection(ctx, dynamic); err != nil {
		t.Fatal(err)
	}
	if hosts, err := s.CollectionHosts(ctx, dynamic.ID); err != nil || len(hosts) != 1 || hosts[0].ID != b.ID {
		t.Fatalf("dynamic members: %+v %v", hosts, err)
	}
	dynamic.MatchTags = map[string]string{"env": "prod", "team": "db"}
	dynamic.Description = "prod databases"
	if err := s.UpdateCollection(ctx, dynamic); err != nil {
		t.Fatal(err)
	}
	if hosts, err := s.CollectionHosts(ctx, dynamic.ID); err != nil || len(hosts) != 0 {
		t.Fatalf("every tag must match: %+v %v", hosts, err)
	}
	got, err := s.GetCollection(ctx, dynamic.ID)
	if err != nil || got.Description != "prod databases" || got.MatchTags["team"] != "db" || !got.Dynamic {
		t.Fatalf("collection round trip: %+v %v", got, err)
	}
	if list, err := s.ListCollections(ctx); err != nil || len(list) != 2 {
		t.Fatalf("list: %+v %v", list, err)
	}
	if err := s.DeleteCollection(ctx, static.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CollectionHosts(ctx, static.ID); err == nil {
		t.Fatal("members of a deleted collection still resolve")
	}
}

func contractScans(t *testing.T, ctx context.Context, s Store) {
	h := mustHost(t, ctx, s)
	start := time.Now().UTC().Truncate(time.Millisecond)
	first := &Scan{HostID: h.ID, Trigger: "manual", Status: ScanRunning, StartedAt: start.Add(-time.Minute)}
	second := &Scan{HostID: h.ID, Trigger: "scheduled", Status: ScanRunning, StartedAt: start}
	for _, sc := range []*Scan{first, second} {
		if err := s.CreateScan(ctx, sc); err != nil {
			t.Fatal(err)
		}
	}
	done := start.Add(1500 * time.Millisecond)
	second.Status, second.FinishedAt, second.DurationMS, second.Error, second.ProbeVersion, second.RiskScore =
		ScanPartial, &done, 1500, "no root", "0.9.10", 42
	if err := s.UpdateScan(ctx, second); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetScan(ctx, second.ID)
	if err != nil || got.Status != ScanPartial || got.DurationMS != 1500 || got.Error != "no root" ||
		got.ProbeVersion != "0.9.10" || got.RiskScore != 42 || got.FinishedAt == nil || got.Trigger != "scheduled" {
		t.Fatalf("scan round trip: %+v %v", got, err)
	}
	list, err := s.ListScansByHost(ctx, h.ID)
	if err != nil || len(list) != 2 || list[0].ID != second.ID || list[1].ID != first.ID {
		t.Fatalf("scans newest first: %+v %v", list, err)
	}
	if list, err := s.ListScansByHost(ctx, "00000000-0000-0000-0000-000000000000"); err != nil || len(list) != 0 {
		t.Fatalf("scans of an unknown host: %+v %v", list, err)
	}
	if _, err := s.GetScan(ctx, "00000000-0000-0000-0000-000000000000"); err == nil {
		t.Fatal("unknown scan returned")
	}
}

func contractScanJobListAndLease(t *testing.T, ctx context.Context, s Store) {
	a := mustHost(t, ctx, s)
	b := &Host{Hostname: "b", PrimaryIP: "10.0.0.2", SSHPort: 22, Mode: ModeScanOnly, Status: StatusPending}
	if err := s.CreateHost(ctx, b); err != nil {
		t.Fatal(err)
	}
	ja, err := s.EnqueueScanJob(ctx, &ScanJob{HostID: a.ID, Trigger: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	jb, err := s.EnqueueScanJob(ctx, &ScanJob{HostID: b.ID, Trigger: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	if list, err := s.ListScanJobs(ctx, a.ID, 10); err != nil || len(list) != 1 || list[0].ID != ja.ID {
		t.Fatalf("jobs for host a: %+v %v", list, err)
	}
	if list, err := s.ListScanJobs(ctx, "", 1); err != nil || len(list) != 1 || list[0].ID != jb.ID {
		t.Fatalf("all jobs, newest first, limited: %+v %v", list, err)
	}

	claimed, err := s.ClaimScanJob(ctx, "w1", time.Now().UTC().Add(5*time.Second), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().UTC().Add(time.Hour).Truncate(time.Millisecond)
	if err := s.RenewScanJobLease(ctx, claimed.ID, "w2", until); err == nil {
		t.Fatal("another worker renewed a scan job lease")
	}
	if err := s.RenewScanJobLease(ctx, claimed.ID, "w1", until); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetScanJob(ctx, claimed.ID)
	if err != nil || got.LeaseUntil == nil || got.LeaseUntil.Sub(until).Abs() > time.Millisecond {
		t.Fatalf("lease not extended: %+v %v", got, err)
	}
	if err := s.CompleteScanJob(ctx, claimed.ID, "w1", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.RenewScanJobLease(ctx, claimed.ID, "w1", until); err == nil {
		t.Fatal("renewed the lease of a finished job")
	}
}

func contractResponseLeaseAndFailure(t *testing.T, ctx context.Context, s Store) {
	h := mustHost(t, ctx, s)
	first := mustResponse(t, ctx, s, h.ID, "alice")
	time.Sleep(5 * time.Millisecond)
	second := mustResponse(t, ctx, s, h.ID, "alice")
	if list, err := s.ListResponseActions(ctx, h.ID, 10); err != nil || len(list) != 2 || list[0].ID != second.ID {
		t.Fatalf("responses newest first: %+v %v", list, err)
	}
	if list, err := s.ListResponseActions(ctx, "", 1); err != nil || len(list) != 1 {
		t.Fatalf("limit: %+v %v", list, err)
	}

	if err := s.ApproveResponseAction(ctx, first.ID, "bob"); err != nil {
		t.Fatal(err)
	}
	claimed, err := s.ClaimResponseAction(ctx, "w1", time.Now().UTC().Add(5*time.Second), time.Minute)
	if err != nil || claimed.ID != first.ID {
		t.Fatalf("claim: %+v %v", claimed, err)
	}
	until := time.Now().UTC().Add(time.Hour)
	if err := s.RenewResponseActionLease(ctx, first.ID, "w2", until); err == nil {
		t.Fatal("another worker renewed a response lease")
	}
	if err := s.RenewResponseActionLease(ctx, first.ID, "w1", until); err != nil {
		t.Fatal(err)
	}
	if err := s.FailResponseAction(ctx, first.ID, "w2", "nope"); err == nil {
		t.Fatal("another worker failed the action")
	}
	if err := s.FailResponseAction(ctx, first.ID, "w1", "nft is required"); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetResponseAction(ctx, first.ID)
	if err != nil || got.Status != ResponseFailed || got.Error != "nft is required" || got.FinishedAt == nil || got.LeaseUntil != nil {
		t.Fatalf("failed action: %+v %v", got, err)
	}
	if err := s.FailResponseAction(ctx, first.ID, "w1", "again"); err == nil {
		t.Fatal("a finished action failed twice")
	}
}
