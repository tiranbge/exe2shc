@echo off
setlocal
cd /d "%~dp0"

rem Prefer the bundled nasm (tools\nasm-2.16.03\nasm.exe), fall back to PATH.
set "NASM=%~dp0..\tools\nasm-2.16.03\nasm.exe"
if exist "%NASM%" goto have_nasm
where nasm >nul 2>nul
if errorlevel 1 (
    echo [ERROR] nasm not found. Install NASM or put nasm.exe in tools\nasm-2.16.03\
    exit /b 1
)
set "NASM=nasm"
:have_nasm

echo [*] Building x64 loader...
"%NASM%" -f bin -o loader_x64.bin loader_x64.asm
if errorlevel 1 goto failed

echo [*] Building x86 loader...
"%NASM%" -f bin -o loader_x86.bin loader_x86.asm
if errorlevel 1 goto failed

rem The self-extracting stubs are assembled on the fly by the packer
rem (tools/pack_b64_lznt1.py). Build them here as a syntax self-check.
echo [*] Checking x64 self-extracting stub (RUN_CONTAINER)...
"%NASM%" -f bin -I .\ -o _chk64.bin -DRUN_CONTAINER dec_b64_lznt1.asm
if errorlevel 1 goto failed

echo [*] Checking x64 self-extracting stub (RUN_RAW)...
"%NASM%" -f bin -I .\ -o _chk64.bin -DRUN_RAW dec_b64_lznt1.asm
if errorlevel 1 goto failed

echo [*] Checking x86 self-extracting stub...
"%NASM%" -f bin -I .\ -o _chk32.bin dec_b64_lznt1_x86.asm
if errorlevel 1 goto failed

del /q _chk64.bin 2>nul
del /q _chk32.bin 2>nul

echo [*] Done: loader_x64.bin / loader_x86.bin (stubs verified)
exit /b 0

:failed
echo [ERROR] build failed
del /q _chk64.bin 2>nul
del /q _chk32.bin 2>nul
exit /b 1
