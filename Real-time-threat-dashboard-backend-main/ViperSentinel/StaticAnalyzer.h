#pragma once
#include "IAnalyzer.h"
#include <fstream>
#include <algorithm>

namespace Sentinel {

    class StaticAnalyzer : public IAnalyzer {
    public:
        std::string getName() const override { return "Static Engine"; }

        AnalysisResult analyze(const std::string& filePath) override {
            AnalysisResult result;
            result.analyzerName = getName();
            result.riskScore = 0;

            std::ifstream file(filePath, std::ios::binary);
            if (!file) {
                result.findings.push_back("Error: Could not open file.");
                return result;
            }

            // PE Header Signature Validation
            char buffer[2];
            file.read(buffer, 2);
            if (buffer[0] == 'M' && buffer[1] == 'Z') {
                result.findings.push_back("PE Header: MZ signature found (Windows Executable).");
            } else {
                result.findings.push_back("Unknown file format.");
            }

            // Keyword Scanning (Simple Strings Search)
            file.seekg(0, std::ios::end);
            size_t size = file.tellg();
            file.seekg(0, std::ios::beg);

            std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
            
            std::vector<std::string> suspicious = {"CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory", "ShellExecute", "WinExec"};
            int matches = 0;
            for (const auto& word : suspicious) {
                if (content.find(word) != std::string::npos) {
                    result.findings.push_back("Suspicious API Call: " + word);
                    matches++;
                }
            }

            if (matches > 0) {
                result.riskScore = 50 + (matches * 10);
                if (result.riskScore > 100) result.riskScore = 100;
                result.isMalicious = true;
            } else {
                result.findings.push_back("No common malicious patterns found.");
                result.riskScore = 10;
                result.isMalicious = false;
            }

            return result;
        }
    };

}
