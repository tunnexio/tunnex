-- PWD-POL-1 D1: one deployment-wide password policy, saved by a server administrator.
-- No row means the defaults (12 characters, letters and numbers not required).
CREATE TABLE password_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL CHECK (revision > 0),
    min_length integer NOT NULL CHECK (min_length BETWEEN 12 AND 64),
    require_letters_and_numbers boolean NOT NULL DEFAULT false,
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TRIGGER set_updated_at BEFORE UPDATE ON password_policy
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
