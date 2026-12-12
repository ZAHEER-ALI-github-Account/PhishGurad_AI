@echo off
REM PhishGuard AI - starts the backend (FastAPI) and frontend (Vite) in two windows.
setlocal
set "ROOT=%~dp0"

REM --- Backend setup (first run only) ---
if not exist "%ROOT%backend\venv\Scripts\python.exe" (
    echo Creating Python virtual environment...
    python -m venv "%ROOT%backend\venv" || goto :error
    "%ROOT%backend\venv\Scripts\python.exe" -m pip install -r "%ROOT%backend\requirements.txt" || goto :error
)
if not exist "%ROOT%backend\.env" (
    echo backend\.env is missing. Copy backend\.env.example to backend\.env and set PG_SECRET_KEY and PG_MASTER_KEY.
    goto :error
)

REM --- Frontend setup (first run only) ---
if not exist "%ROOT%frontend\node_modules" (
    echo Installing frontend packages...
    pushd "%ROOT%frontend"
    call npm install || (popd & goto :error)
    popd
)

echo Starting backend on http://127.0.0.1:8000 ...
start "PhishGuard Backend" /D "%ROOT%backend" cmd /k "venv\Scripts\python.exe -m uvicorn app.main:app --reload"

echo Starting frontend on http://localhost:5173 ...
start "PhishGuard Frontend" /D "%ROOT%frontend" cmd /k "npm run dev"

REM Give the servers a moment, then open the app in the browser.
timeout /t 5 /nobreak >nul
start "" http://localhost:5173

echo PhishGuard AI is starting. Close the two server windows to stop it.
exit /b 0

:error
echo Setup failed - see the message above.
pause
exit /b 1
