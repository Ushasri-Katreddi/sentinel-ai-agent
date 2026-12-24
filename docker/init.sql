\getenv app_password SENTINEL_DB_APP
CREATE ROLE sentinel_app LOGIN PASSWORD :'app_password';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO sentinel_app;
