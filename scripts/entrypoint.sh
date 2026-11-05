#!/bin/sh
set -eu
cd /app/platform
alembic -c alembic.ini upgrade head
python -m govagent_platform.cli bootstrap-from-env
exec uvicorn govagent_platform.api.main:create_app --factory --host 0.0.0.0 --port 8070
