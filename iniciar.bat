@echo off
title WiFi Lens
cd /d "%~dp0"
where node >nul 2>nul || (echo Necesitas Node.js: https://nodejs.org & pause & exit /b 1)
node server.js
