package store

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
	"time"
)

func openTest(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s, path
}

func TestMigrationsAreIdempotent(t *testing.T) {
	_, path := openTest(t)
	s2, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() {
		if err := s2.Close(); err != nil {
			t.Error(err)
		}
	})
	files, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s2.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != len(files) {
		t.Fatalf("schema_migrations rows = %d, want %d", n, len(files))
	}
}

func TestSessionLifecycle(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	now := time.Unix(1_800_000_000, 0)

	u := User{Sub: "sub-1", Email: "a@example.com", Name: "A", LastLoginAt: now}
	if err := s.UpsertUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	u.IsAdmin, u.Email = true, "a2@example.com"
	if err := s.UpsertUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, "h1", "sub-1", "csrf-1", now); err != nil {
		t.Fatal(err)
	}

	got, err := s.SessionByHash(ctx, "h1")
	if err != nil {
		t.Fatal(err)
	}
	if got.User.Email != "a2@example.com" || !got.User.IsAdmin || got.CSRFToken != "csrf-1" || !got.CreatedAt.Equal(now) {
		t.Fatalf("unexpected session: %+v", got)
	}

	later := now.Add(time.Hour)
	if err := s.TouchSession(ctx, "h1", later); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.SessionByHash(ctx, "h1"); !got.LastSeenAt.Equal(later) {
		t.Fatalf("last_seen_at = %v, want %v", got.LastSeenAt, later)
	}

	// Not idle, but created too long ago.
	n, err := s.DeleteExpiredSessions(ctx, now, later)
	if err != nil || n != 1 {
		t.Fatalf("DeleteExpiredSessions = %d, %v; want 1", n, err)
	}
	if _, err := s.SessionByHash(ctx, "h1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: err = %v, want ErrNotFound", err)
	}
}

func TestSessionRequiresUser(t *testing.T) {
	s, _ := openTest(t)
	if err := s.CreateSession(context.Background(), "h", "missing", "c", time.Now()); err == nil {
		t.Fatal("session for unknown user was accepted; foreign keys are not enforced")
	}
}

func TestDeleteUserSessions(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	now := time.Unix(1_800_000_000, 0)
	for _, u := range []User{
		{Sub: "sub-1", Email: "a@example.com", Name: "A", LastLoginAt: now},
		{Sub: "sub-2", Email: "b@example.com", Name: "B", LastLoginAt: now},
	} {
		if err := s.UpsertUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range []string{"h1", "h2"} {
		if err := s.CreateSession(ctx, h, "sub-1", "csrf", now); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreateSession(ctx, "h3", "sub-2", "csrf", now); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUserSessions(ctx, "sub-1"); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"h1", "h2"} {
		if _, err := s.SessionByHash(ctx, h); !errors.Is(err, ErrNotFound) {
			t.Fatalf("session %s still present: %v", h, err)
		}
	}
	if _, err := s.SessionByHash(ctx, "h3"); err != nil {
		t.Fatalf("another user's session was removed: %v", err)
	}
}

func TestUpsertUserRejectsDuplicateEmail(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	now := time.Unix(1_800_000_000, 0)
	if err := s.UpsertUser(ctx, User{Sub: "sub-1", Email: "alice@example.com", Name: "Alice", LastLoginAt: now}); err != nil {
		t.Fatal(err)
	}
	// A different subject with the same email (any case) is rejected.
	if err := s.UpsertUser(ctx, User{Sub: "sub-2", Email: "ALICE@example.com", Name: "Mallory", LastLoginAt: now}); !errors.Is(err, ErrEmailTaken) {
		t.Fatalf("duplicate email: err = %v, want ErrEmailTaken", err)
	}
	// The original subject can still log in and update its own record.
	if err := s.UpsertUser(ctx, User{Sub: "sub-1", Email: "alice@example.com", Name: "Alice R", LastLoginAt: now}); err != nil {
		t.Fatalf("re-login of the owning subject: %v", err)
	}
	// Once the owner moves to a new email, the old one is free for another subject.
	if err := s.UpsertUser(ctx, User{Sub: "sub-1", Email: "alice.r@example.com", Name: "Alice R", LastLoginAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertUser(ctx, User{Sub: "sub-2", Email: "alice@example.com", Name: "Someone", LastLoginAt: now}); err != nil {
		t.Fatalf("email freed by the owner moving away: %v", err)
	}
}

func TestReserveCountsLiveSCEPChallenge(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	t0 := time.Unix(1_800_000_000, 0)
	if err := s.UpsertUser(ctx, User{Sub: "sub-1", Email: "a@example.com", Name: "A", LastLoginAt: t0}); err != nil {
		t.Fatal(err)
	}
	one := 1
	if err := s.SetUserCertLimit(ctx, "sub-1", &one); err != nil {
		t.Fatal(err)
	}
	// Reserve one SCEP enrolment (created at t0), then give it a challenge that
	// stays valid well past the reservation window, as a late profile download does.
	if err := s.ReserveCertificate(ctx, Certificate{ID: "a", UserSub: "sub-1", DeviceName: "iPhone", Method: "scep"}, t0, t0.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSCEPChallenge(ctx, "a", "hash-a", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Later, record "a" no longer counts by created_at, but its challenge is
	// still live, so a second reservation must still be refused at limit 1.
	t1 := t0.Add(30 * time.Minute)
	err := s.ReserveCertificate(ctx, Certificate{ID: "b", UserSub: "sub-1", DeviceName: "iPad", Method: "scep"}, t1, t1)
	if !errors.Is(err, ErrLimitReached) {
		t.Fatalf("second reservation while a challenge is live: err = %v, want ErrLimitReached", err)
	}
	// Once the challenge has expired, the slot frees up again.
	t2 := t0.Add(2 * time.Hour)
	if err := s.ReserveCertificate(ctx, Certificate{ID: "c", UserSub: "sub-1", DeviceName: "iPad", Method: "scep"}, t2, t2); err != nil {
		t.Fatalf("after the challenge expired: %v", err)
	}
}

func TestReserveRejectsEmailHeldByAnotherSubject(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	t0 := time.Unix(1_800_000_000, 0)
	future := t0.Add(365 * 24 * time.Hour)
	pendingSince := t0.Add(-time.Hour)

	// alice holds an active certificate for alice@example.com.
	if err := s.UpsertUser(ctx, User{Sub: "sub-alice", Email: "alice@example.com", Name: "Alice", LastLoginAt: t0}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReserveCertificate(ctx, Certificate{ID: "cert-alice", UserSub: "sub-alice", DeviceName: "iPhone", Method: "browser", Email: "alice@example.com"}, t0, pendingSince); err != nil {
		t.Fatal(err)
	}
	if err := s.ActivateCertificate(ctx, "cert-alice", "serial-alice", t0, future); err != nil {
		t.Fatal(err)
	}

	// alice's address is reassigned to a new hire, so alice renames and bob
	// takes alice@example.com. alice's certificate still carries it.
	if err := s.UpsertUser(ctx, User{Sub: "sub-alice", Email: "alice.new@example.com", Name: "Alice", LastLoginAt: t0}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertUser(ctx, User{Sub: "sub-bob", Email: "alice@example.com", Name: "Bob", LastLoginAt: t0}); err != nil {
		t.Fatal(err)
	}

	// bob must not get a certificate for an email that alice still holds, even
	// though the users table now maps it to bob. Case is ignored.
	err := s.ReserveCertificate(ctx, Certificate{ID: "cert-bob", UserSub: "sub-bob", DeviceName: "Laptop", Method: "browser", Email: "ALICE@example.com"}, t0, pendingSince)
	if !errors.Is(err, ErrEmailActiveElsewhere) {
		t.Fatalf("bob reservation while alice holds the email: err = %v, want ErrEmailActiveElsewhere", err)
	}

	// alice may still add her own second device for the email she holds.
	if err := s.ReserveCertificate(ctx, Certificate{ID: "cert-alice-2", UserSub: "sub-alice", DeviceName: "iPad", Method: "browser", Email: "alice@example.com"}, t0, pendingSince); err != nil {
		t.Fatalf("alice second device for her own held email: %v", err)
	}

	// Once an administrator revokes alice's certificate, bob can enroll.
	if err := s.RevokeCertificate(ctx, "cert-alice", "sub-admin", "offboarding", t0); err != nil {
		t.Fatal(err)
	}
	if err := s.ReserveCertificate(ctx, Certificate{ID: "cert-bob", UserSub: "sub-bob", DeviceName: "Laptop", Method: "browser", Email: "alice@example.com"}, t0, pendingSince); err != nil {
		t.Fatalf("bob reservation after alice's certificate was revoked: %v", err)
	}
}
