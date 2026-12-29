-- email records the identity (the CN and email SAN) that the certificate
-- carries. It lets the one-email-one-subject rule be enforced against issued
-- certificates, not only the mutable users table, so a certificate that
-- outlived an email reassignment cannot shadow the email's new owner.
ALTER TABLE certificates ADD COLUMN email TEXT;

-- Backfill from each owner's current email. This is exact unless the owner's
-- email was already reassigned before this migration, which AuthStep cannot
-- reconstruct from its own data.
UPDATE certificates SET email = (SELECT email FROM users WHERE users.sub = certificates.user_sub);
