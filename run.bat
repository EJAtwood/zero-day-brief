@echo off
cd /d "%~dp0"
where py >nul 2>nul && (start "" http://localhost:8787 & py serve.py %*) || (start "" http://localhost:8787 & python serve.py %*)
