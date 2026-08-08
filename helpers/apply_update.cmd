@echo off
REM Walmart Account Generator -- auto-update helper (onefile).
REM
REM Spawned (detached) by the running .exe right before it exits. Waits for
REM the parent .exe to release its file lock, swaps the staged .exe over the
REM running .exe, then relaunches it via Windows Task Scheduler (works in
REM interactive, SSH, and headless service contexts).
REM
REM Args:
REM   %1 = full path to the staged .exe (staging/WalmartAccountGen.exe)
REM   %2 = install directory (folder containing the live WalmartAccountGen.exe)
REM   %3 = full path to the live WalmartAccountGen.exe (the target to replace)
REM   %4 = parent .exe PID -- we poll until this PID is gone

setlocal EnableDelayedExpansion

set "STAGED_EXE=%~1"
set "INSTALL_DIR=%~2"
set "TARGET_EXE=%~3"
set "PARENT_PID=%~4"
set "LOG=%INSTALL_DIR%\updater_apply.log"
set "TASK_NAME=WalmartAccountGenRelaunch"

echo [updater] ===== apply_update.cmd started ===== > "%LOG%"
echo [updater] staged=%STAGED_EXE% >> "%LOG%"
echo [updater] install=%INSTALL_DIR% >> "%LOG%"
echo [updater] target=%TARGET_EXE% >> "%LOG%"
echo [updater] parent_pid=%PARENT_PID% >> "%LOG%"
echo [updater] log=%LOG% >> "%LOG%"

REM Wait for the parent .exe to exit (cap at 30s).
REM PowerShell-based check -- avoids pipe/stdin issues in detached consoleless cmd.exe.
set "WAIT_COUNT=0"
:waitloop
powershell -NoProfile -NonInteractive -Command "if (Get-Process -Id %PARENT_PID% -ErrorAction SilentlyContinue | Where-Object Name -eq 'WalmartAccountGen') { exit 0 } else { exit 1 }" >NUL 2>&1
if errorlevel 1 (
  echo [updater] parent PID %PARENT_PID% exited after %WAIT_COUNT%s >> "%LOG%"
  goto do_swap
)
set /A WAIT_COUNT+=1
if !WAIT_COUNT! GTR 30 (
  echo [updater] timed out waiting for PID; proceeding anyway >> "%LOG%"
  goto do_swap
)
powershell -NoProfile -NonInteractive -Command "Start-Sleep -Seconds 1" >NUL 2>&1
goto waitloop

:do_swap
REM PyInstaller onefile extracts to %TEMP%\_MEIxxxx on launch; the .exe file
REM itself is just a self-extracting stub, which means Windows releases the
REM lock the moment the bootloader is done copying. Still, give it a beat in
REM case AV/indexer is holding it.
powershell -NoProfile -NonInteractive -Command "Start-Sleep -Milliseconds 500" >NUL 2>&1

echo [updater] backing up current exe -> %TARGET_EXE%.bak >> "%LOG%"
if exist "%TARGET_EXE%.bak" del /Q "%TARGET_EXE%.bak" >> "%LOG%" 2>&1
move /Y "%TARGET_EXE%" "%TARGET_EXE%.bak" >> "%LOG%" 2>&1
if errorlevel 1 (
  echo [updater] WARN: backup move failed; attempting in-place replace anyway >> "%LOG%"
)

echo [updater] moving staged -> target >> "%LOG%"
move /Y "%STAGED_EXE%" "%TARGET_EXE%" >> "%LOG%" 2>&1
if errorlevel 1 (
  echo [updater] ERROR: swap failed; restoring backup >> "%LOG%"
  if exist "%TARGET_EXE%.bak" move /Y "%TARGET_EXE%.bak" "%TARGET_EXE%" >> "%LOG%" 2>&1
  exit /b 1
)
echo [updater] swap OK >> "%LOG%"

REM Backup is kept for one cycle so a manual rollback is possible if the new
REM exe crashes on launch. Next update overwrites it.

REM Relaunch via user-context scheduled task — the only thing we've found
REM that reliably keeps the spawned .exe alive after the detached helper
REM exits.
REM
REM History of attempts (each failed in its own way):
REM   - schtasks /RU SYSTEM (0.1.0-0.1.22) — Access denied under non-elevated
REM     parent.
REM   - powershell Start-Process (0.1.23-0.1.25) — spawned exe died with the
REM     detached PowerShell host (console handle inheritance).
REM   - cmd start "" (0.1.26) — spawned exe also died (no console allocated
REM     from a console-less detached cmd.exe).
REM   - schtasks /SC ONCE (no /RU SYSTEM) (0.1.27+) — runs as current user,
REM     fully detaches from the helper, survives helper exit.
REM
REM We use boot.cmd as the task target so stdout/stderr are captured to
REM boot.log; the wrapper is written fresh on every relaunch.
echo [updater] writing relaunch wrapper >> "%LOG%"
> "%INSTALL_DIR%\_relaunch.cmd" echo @echo off
>> "%INSTALL_DIR%\_relaunch.cmd" echo cd /d "%INSTALL_DIR%"
>> "%INSTALL_DIR%\_relaunch.cmd" echo "%TARGET_EXE%" ^> "%INSTALL_DIR%\boot.log" 2^>^&1

echo [updater] scheduling user-context relaunch task >> "%LOG%"
schtasks /Delete /TN "%TASK_NAME%" /F >NUL 2>&1
schtasks /Create /SC ONCE /TN "%TASK_NAME%" /TR "\"%INSTALL_DIR%\_relaunch.cmd\"" /ST 00:00 /F >> "%LOG%" 2>&1
schtasks /Run /TN "%TASK_NAME%" >> "%LOG%" 2>&1
echo [updater] relaunch dispatched >> "%LOG%"

endlocal
exit /b 0
