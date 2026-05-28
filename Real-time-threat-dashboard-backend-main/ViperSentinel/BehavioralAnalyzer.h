#pragma once
#include "IAnalyzer.h"
#include <windows.h>
#include <tlhelp32.h>
#include <vector>

namespace Sentinel {

    class BehavioralAnalyzer : public IAnalyzer {
    public:
        std::string getName() const override { return "Behavioral Engine"; }

        AnalysisResult analyze(const std::string& filePath) override {
            AnalysisResult result;
            result.analyzerName = getName();
            
            // Real Process Scanning (Heuristic Behavioral Check)
            HANDLE hProcessSnap;
            PROCESSENTRY32 pe32;
            hProcessSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            
            if (hProcessSnap == INVALID_HANDLE_VALUE) {
                result.findings.push_back("Error: Failed to scan active processes.");
                return result;
            }

            pe32.dwSize = sizeof(PROCESSENTRY32);
            std::vector<std::string> blacklist = {"mimikatz.exe", "netcat.exe", "nc.exe", "prowl.exe", "metasploit"};
            int detectedCount = 0;

            if (Process32First(hProcessSnap, &pe32)) {
                do {
                    std::string procName = pe32.szExeFile;
                    for (const auto& bad : blacklist) {
                        if (procName.find(bad) != std::string::npos) {
                            result.findings.push_back("Suspicious Active Process: " + procName);
                            detectedCount++;
                        }
                    }
                } while (Process32Next(hProcessSnap, &pe32));
            }
            CloseHandle(hProcessSnap);

            if (detectedCount > 0) {
                result.riskScore = 70 + (detectedCount * 10);
                if (result.riskScore > 100) result.riskScore = 100;
                result.isMalicious = true;
            } else {
                result.findings.push_back("No suspicious active processes detected in memory.");
                result.riskScore = 5;
                result.isMalicious = false;
            }

            return result;
        }
    };

}
