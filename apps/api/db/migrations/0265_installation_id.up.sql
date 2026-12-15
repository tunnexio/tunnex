-- BYODB-UX-1 D8, D10: a stable identity for this installation's database. A credential rotation or a move
-- compares it before switching, so a URL that points at another installation's database (or an empty one)
-- is refused. Created once; a restore from a backup carries it with the data.
INSERT INTO system_settings (key, value) VALUES ('installation_id', gen_random_uuid()::text)
ON CONFLICT (key) DO NOTHING;
