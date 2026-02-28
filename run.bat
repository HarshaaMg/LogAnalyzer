@echo off
echo Compiling and running LogAnalyzer using WSL...
wsl -e bash -c "g++ main.cpp -o LogAnalyzer -std=c++11 -pthread && ./LogAnalyzer"
echo.
pause
