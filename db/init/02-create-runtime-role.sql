-- Executed by the PostgreSQL bootstrap superuser on first database creation.
SELECT format('CREATE ROLE terrascan_app LOGIN PASSWORD %L', :'app_password') \gexec
GRANT CONNECT ON DATABASE terrascan TO terrascan_app;
