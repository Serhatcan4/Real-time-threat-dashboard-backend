#pragma once
#include <string>
#include <vector>

namespace Sentinel {

    struct AnalysisResult {
        std::string analyzerName;
        int riskScore; // 0-100
        std::vector<std::string> findings;
        bool isMalicious;
    };

    // Abstract Base Class for OOP requirement
    class IAnalyzer {
    public:
        virtual ~IAnalyzer() {}
        virtual AnalysisResult analyze(const std::string& filePath) = 0;
        virtual std::string getName() const = 0;
    };

}
