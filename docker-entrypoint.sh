#!/bin/sh
set -e
# Ingest logs (demo data if SIEM_GENERATE=1), then start the dashboard.
if [ "${SIEM_GENERATE:-1}" = "1" ]; then
  python -m siem.pipeline --generate --logs "${SIEM_LOG_DIR:-data/sample}"
else
  python -m siem.pipeline --logs "${SIEM_LOG_DIR:-data/sample}"
fi
exec streamlit run app/dashboard.py --server.address=0.0.0.0 --server.port=8501
