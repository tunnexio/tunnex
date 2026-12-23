-- name: GetPasswordPolicy :one
-- PWD-POL-1: the saved policy. No row: the caller uses password.DefaultPolicy.
SELECT revision, min_length, require_letters_and_numbers, updated_at FROM password_policy WHERE singleton;
