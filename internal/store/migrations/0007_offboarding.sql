-- offboarded_at records when an admin revoked all of a user's access. While it
-- is set, no certificate issuance that was authorized before the revoke may
-- complete. A later successful sign-in (which only an authorized user in the
-- issuer group can perform) clears it.
ALTER TABLE users ADD COLUMN offboarded_at INTEGER;
