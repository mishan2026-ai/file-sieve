@echo off
rem Launch File Sieve without a console window (falls back gracefully).
where pythonw >nul 2>&1 && (start "" pythonw "%~dp0file_sieve.py" & exit /b)
python "%~dp0file_sieve.py"
