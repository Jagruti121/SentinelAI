@echo off
echo Starting SentinelAI Backend...
cd /d "%~dp0backend"
python -m uvicorn server:app --host 0.0.0.0 --port 8001 --reload
