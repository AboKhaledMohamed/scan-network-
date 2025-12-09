@echo off
echo Starting NetDiag Pro Application...
echo.

echo Step 1: Stopping any existing Node.js processes...
taskkill /f /im node.exe >nul 2>&1
echo.

echo Step 2: Starting SQLite Server...
start "SQLite Server" cmd /k "node server-sqlite.js"
timeout /t 3 /nobreak >nul
echo.

echo Step 3: Starting React Frontend...
start "React Frontend" cmd /k "npm start"
timeout /t 3 /nobreak >nul
echo.

echo Application is starting...
echo.
echo Backend Server: http://localhost:5000
echo Frontend App: http://localhost:3000
echo.
echo Press any key to close this window...
pause >nul 