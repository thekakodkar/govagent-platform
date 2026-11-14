#!/bin/sh
# Container entrypoint.
#
#   entrypoint.sh            run migrations (unless disabled), bootstrap, serve
#   entrypoint.sh migrate    run migrations and exit (use as a one-shot job)
#   entrypoint.sh <command>  exec any other command
#
# Migrations are serialized by an advisory lock, so replicas may start together. In production
# run them once as a separate job and set PLATFORM_RUN_MIGRATIONS=false on the API, so the API
# container never holds the owner database credentials.
set -eu
cd /app

case "${1:-serve}" in
    migrate)
        exec alembic -c alembic.ini upgrade head
        ;;
    serve) ;;
    *)
        exec "$@"
        ;;
esac

if [ "${PLATFORM_RUN_MIGRATIONS:-true}" = "true" ]; then
    alembic -c alembic.ini upgrade head
fi

python -m govagent_platform.cli bootstrap-from-env

# exec makes uvicorn PID 1 so it receives SIGTERM and drains in-flight requests for up to
# PLATFORM_SHUTDOWN_TIMEOUT seconds. The platform writes its own request log, so uvicorn's is off.
exec uvicorn govagent_platform.api.main:create_app --factory \
    --host 0.0.0.0 --port "${PORT:-8070}" \
    --workers "${PLATFORM_WORKERS:-1}" \
    --timeout-graceful-shutdown "${PLATFORM_SHUTDOWN_TIMEOUT:-30}" \
    --no-server-header --no-access-log
