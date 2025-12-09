@echo off
echo Stopping NetDiag Pro Application...
echo.

echo Stopping all Node.js processes...
taskkill /f /im node.exe
echo.

echo Application stopped successfully!
echo.
pause 