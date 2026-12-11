alter table "user" add column email_verification_expires_at timestamp with time zone;
alter table "user" add column password_reset_expires_at timestamp with time zone;
