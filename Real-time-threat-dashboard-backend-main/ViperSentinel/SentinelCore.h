#define _CRT_SECURE_NO_WARNINGS
#pragma once
#include <vector>
#include <string>
#include <chrono>
#include <random>
#include <algorithm>
#include <iostream>
#include <sstream>
#include <iomanip>
#include "IAnalyzer.h"
#include "StaticAnalyzer.h"
#include "BehavioralAnalyzer.h"
#include <memory>
#include <ctime>
#include <cstdlib>
#include <windows.h>
#include <psapi.h>

namespace Sentinel {

    struct Threat {
        std::string name;
        std::string type;
        int severity; // 1-10
        std::string status;
        std::string timestamp;
    };

    struct SystemStats {
        float cpuUsage;
        float ramUsage;
        float networkTraffic;
        int activeThreats;
    };

    class CoreEngine {
    public:
        CoreEngine() {
            std::srand(static_cast<unsigned int>(std::time(nullptr)));
            lastUpdateTime = std::chrono::system_clock::now();
            initializeThreats();
            
            analyzers.push_back(std::make_unique<StaticAnalyzer>());
            analyzers.push_back(std::make_unique<BehavioralAnalyzer>());
        }

        void update() {
            auto now = std::chrono::system_clock::now();
            std::chrono::duration<float> elapsed = now - lastUpdateTime;
            
            if (elapsed.count() > 1.0f) {
                updateTelemetry();
                lastUpdateTime = now;
            }
        }

        SystemStats getStats() const { return stats; }
        const std::vector<Threat>& getThreats() const { return threats; }

        void scanFile(const std::string& filePath) {
            std::cout << "\n[!] INITIATING DEEP SCAN: " << filePath << std::endl;
            
            for (const auto& analyzer : analyzers) {
                std::cout << "[*] Running " << analyzer->getName() << "..." << std::endl;
                AnalysisResult result = analyzer->analyze(filePath);
                
                Threat t;
                t.name = filePath.substr(filePath.find_last_of("\\") + 1);
                t.type = result.findings[0];
                t.severity = result.riskScore / 10;
                t.status = result.isMalicious ? "QUARANTINED" : "CLEAN";
                
                auto now = std::chrono::system_clock::now();
                auto in_time_t = std::chrono::system_clock::to_time_t(now);
                std::stringstream ss;
                ss << std::put_time(std::localtime(&in_time_t), "%H:%M:%S");
                t.timestamp = ss.str();
                
                threats.insert(threats.begin(), t);
            }
        }

    private:
        SystemStats stats;
        std::vector<Threat> threats;
        std::vector<std::unique_ptr<IAnalyzer>> analyzers;
        std::chrono::system_clock::time_point lastUpdateTime;

        void initializeThreats() {
            // Real-time threat list starts empty
            threats = {};
        }

        void updateTelemetry() {
            // Real RAM Usage
            MEMORYSTATUSEX memInfo;
            memInfo.dwLength = sizeof(MEMORYSTATUSEX);
            GlobalMemoryStatusEx(&memInfo);
            stats.ramUsage = static_cast<float>(memInfo.dwMemoryLoad);

            // Real CPU Usage (Simplified snapshot)
            static ULONGLONG lastIdleTime = 0, lastKernelTime = 0, lastUserTime = 0;
            FILETIME idleTime, kernelTime, userTime;
            if (GetSystemTimes(&idleTime, &kernelTime, &userTime)) {
                ULONGLONG curIdleTime = ((ULONGLONG)idleTime.dwHighDateTime << 32) | idleTime.dwLowDateTime;
                ULONGLONG curKernelTime = ((ULONGLONG)kernelTime.dwHighDateTime << 32) | kernelTime.dwLowDateTime;
                ULONGLONG curUserTime = ((ULONGLONG)userTime.dwHighDateTime << 32) | userTime.dwLowDateTime;

                if (lastIdleTime != 0) {
                    ULONGLONG idleDiff = curIdleTime - lastIdleTime;
                    ULONGLONG kernelDiff = curKernelTime - lastKernelTime;
                    ULONGLONG userDiff = curUserTime - lastUserTime;
                    ULONGLONG totalDiff = kernelDiff + userDiff;
                    if (totalDiff > 0) {
                        stats.cpuUsage = 100.0f - (static_cast<float>(idleDiff) * 100.0f / totalDiff);
                    }
                }
                lastIdleTime = curIdleTime;
                lastKernelTime = curKernelTime;
                lastUserTime = curUserTime;
            }

            // Real Network (Placeholder or simpler metric if complex)
            stats.networkTraffic = 0.5f; // Hard to get instant KB/s without sampling, but better than rand()

            stats.activeThreats = static_cast<int>(std::count_if(threats.begin(), threats.end(), 
                [](const Threat& t) { return t.status == "Active" || t.status == "Detected"; }));
        }
    };
}
