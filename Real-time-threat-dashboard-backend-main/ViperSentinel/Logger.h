#define _CRT_SECURE_NO_WARNINGS
#pragma once
#include <iostream>
#include <fstream>
#include <string>
#include <mutex>
#include <ctime>

namespace Sentinel {
    class Logger {
    public:
        static void Log(const std::string& level, const std::string& message) {
            static std::mutex mtx;
            std::lock_guard<std::mutex> lock(mtx);
            
            std::time_t now = std::time(nullptr);
            char timestamp[20];
            std::strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", std::localtime(&now));

            std::ofstream logFile("sentinel_activity.log", std::ios::app);
            logFile << "[" << timestamp << "] [" << level << "] " << message << std::endl;
        }
    };
}
