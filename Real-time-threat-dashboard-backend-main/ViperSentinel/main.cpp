#include <iostream>
#include <thread>
#include <vector>
#include <string>
#include <iomanip>
#include <windows.h>
#include <cstdlib>
#include <chrono>
#include "SentinelCore.h"
#include "Logger.h"

// ANSI Color Codes
#define RESET   "\033[0m"
#define BOLD    "\033[1m"
#define CYAN    "\033[36m"
#define GREEN   "\033[32m"
#define RED     "\033[31m"
#define YELLOW  "\033[33m"
#define BLUE    "\033[34m"
#define MAGENTA "\033[35m"
#define BG_GRAY "\033[48;5;235m"

void ClearScreen() {
    COORD cursorPosition;
    cursorPosition.X = 0;
    cursorPosition.Y = 0;
    SetConsoleCursorPosition(GetStdHandle(STD_OUTPUT_HANDLE), cursorPosition);
}

void DrawHeader() {
    std::cout << BG_GRAY << CYAN << BOLD;
    std::cout << "========================================================================================" << std::endl;
    std::cout << "  VIPER SENTINEL | ADVANCED THREAT INTELLIGENCE & MALWARE ANALYSIS | v1.0.0             " << std::endl;
    std::cout << "========================================================================================" << RESET << std::endl;
}

void DrawStats(const Sentinel::SystemStats& stats) {
    std::cout << BOLD << " [ SYSTEM TELEMETRY ] " << RESET << std::endl;
    
    // CPU Bar
    std::cout << " CPU Usage: [";
    int cpuBars = static_cast<int>(stats.cpuUsage / 5);
    for (int i = 0; i < 20; ++i) {
        if (i < cpuBars) std::cout << GREEN << "|" << RESET;
        else std::cout << ".";
    }
    std::cout << "] " << std::fixed << std::setprecision(1) << stats.cpuUsage << "%" << std::endl;

    // RAM Bar
    std::cout << " RAM Usage: [";
    int ramBars = static_cast<int>(stats.ramUsage / 5);
    for (int i = 0; i < 20; ++i) {
        if (i < ramBars) std::cout << BLUE << "|" << RESET;
        else std::cout << ".";
    }
    std::cout << "] " << std::fixed << std::setprecision(1) << stats.ramUsage << "%" << std::endl;

    std::cout << " Net Traffic: " << CYAN << stats.networkTraffic << " KB/s" << RESET;
    std::cout << " | Active Threats: " << RED << stats.activeThreats << RESET << std::endl;
    std::cout << "----------------------------------------------------------------------------------------" << std::endl;
}

void DrawThreatFeed(const std::vector<Sentinel::Threat>& threats) {
    std::cout << BOLD << YELLOW << " [ LIVE THREAT FEED ] " << RESET << std::endl;
    std::cout << std::left << std::setw(25) << " NAME" << std::setw(15) << "TYPE" << std::setw(10) << "SEV" << std::setw(15) << "STATUS" << "TIMESTAMP" << std::endl;
    std::cout << " --------------------------------------------------------------------------------------" << std::endl;

    int count = 0;
    for (const auto& t : threats) {
        if (count++ >= 8) break; // Show last 8

        std::string sevColor = (t.severity > 7) ? RED : (t.severity > 4 ? YELLOW : GREEN);
        
        std::cout << " " << std::left << std::setw(25) << t.name 
                  << std::setw(15) << t.type 
                  << sevColor << std::setw(10) << std::to_string(t.severity) + "/10" << RESET
                  << std::setw(15) << t.status 
                  << t.timestamp << std::endl;
    }
}

void DrawFooter() {
    std::cout << "----------------------------------------------------------------------------------------" << std::endl;
    std::cout << CYAN << " [S] SCAN FILE  [T] RUN TESTS  [Q] QUIT " << RESET << " | Status: " << GREEN << "SECURE" << RESET << std::endl;
}

int main() {
    // Enable ANSI support on Windows
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD dwMode = 0;
    GetConsoleMode(hOut, &dwMode);
    dwMode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    SetConsoleMode(hOut, dwMode);

    Sentinel::Logger::Log("INFO", "Viper Sentinel System Booted Successfully.");

    Sentinel::CoreEngine engine;
    bool running = true;

    // Hide Cursor
    CONSOLE_CURSOR_INFO cursorInfo;
    GetConsoleCursorInfo(hOut, &cursorInfo);
    cursorInfo.bVisible = FALSE;
    SetConsoleCursorInfo(hOut, &cursorInfo);

    system("cls");

    while (running) {
        engine.update();
        ClearScreen();
        DrawHeader();
        DrawStats(engine.getStats());
        DrawThreatFeed(engine.getThreats());
        DrawFooter();

        if (GetAsyncKeyState('Q') & 0x8000) running = false;
        if (GetAsyncKeyState('S') & 0x8000) {
            engine.scanFile(".\\sample_scan.exe");
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }

    // Restore Cursor
    cursorInfo.bVisible = TRUE;
    SetConsoleCursorInfo(hOut, &cursorInfo);

    return 0;
}
