#include <iostream>
#include <fstream>
#include <string>
#include <regex>
#include <unordered_map>
#include <map>
#include <vector>
#include <thread>
#include <mutex>

using namespace std;

class LogAnalyzer {
private:
    unordered_map<string, int> failedLogins;
    map<string, int> appCrashes;
    vector<string> highCPUEvents;
    mutex mtx; // protects shared data

    void processAuthChunk(const vector<string>& lines) {
        regex failedRegex("Failed password.*from ([0-9\\.]+)");
        for (const auto& line : lines) {
            smatch match;
            if (regex_search(line, match, failedRegex)) {
                lock_guard<mutex> lock(mtx);
                failedLogins[match[1]]++;
            }
        }
    }

    void processSysChunk(const vector<string>& lines) {
        regex crashRegex("(\\w+)\\[\\d+\\]: segfault");
        regex cpuRegex("CPU usage.*([0-9]+)%");
        for (const auto& line : lines) {
            smatch match;
            if (regex_search(line, match, crashRegex)) {
                lock_guard<mutex> lock(mtx);
                appCrashes[match[1]]++;
            }
            if (regex_search(line, match, cpuRegex)) {
                int usage = stoi(match[1]);
                if (usage > 80) {
                    lock_guard<mutex> lock(mtx);
                    highCPUEvents.push_back(line);
                }
            }
        }
    }

    vector<string> readFile(const string& filename) {
        ifstream file(filename);
        vector<string> lines;
        string line;
        while (getline(file, line)) {
            lines.push_back(line);
        }
        return lines;
    }

public:
    void analyzeAuthLog(const string& filename, int numThreads = 4) {
        auto lines = readFile(filename);
        if (lines.empty()) return;
        
        vector<thread> threads;
        int chunkSize = lines.size() / numThreads;
        if (chunkSize == 0) {
            chunkSize = 1;
            numThreads = lines.size();
        }

        for (int i = 0; i < numThreads; i++) {
            int start = i * chunkSize;
            int end = (i == numThreads - 1) ? lines.size() : start + chunkSize;
            vector<string> chunk(lines.begin() + start, lines.begin() + end);
            threads.emplace_back(&LogAnalyzer::processAuthChunk, this, chunk);
        }
        for (auto& t : threads) t.join();
    }

    void analyzeSysLog(const string& filename, int numThreads = 4) {
        auto lines = readFile(filename);
        if (lines.empty()) return;
        
        vector<thread> threads;
        int chunkSize = lines.size() / numThreads;
        if (chunkSize == 0) {
            chunkSize = 1;
            numThreads = lines.size();
        }

        for (int i = 0; i < numThreads; i++) {
            int start = i * chunkSize;
            int end = (i == numThreads - 1) ? lines.size() : start + chunkSize;
            vector<string> chunk(lines.begin() + start, lines.begin() + end);
            threads.emplace_back(&LogAnalyzer::processSysChunk, this, chunk);
        }
        for (auto& t : threads) t.join();
    }

    void generateReport(ostream& out) {
        out << "===== Log Analysis Report =====\n";

        out << "\nSuspicious IPs (Failed Logins):\n";
        for (auto& entry : failedLogins) {
            out << "IP: " << entry.first << " | Attempts: " << entry.second << "\n";
        }

        out << "\nApplication Crashes:\n";
        for (auto& entry : appCrashes) {
            out << "App: " << entry.first << " | Crashes: " << entry.second << "\n";
        }

        out << "\nHigh CPU Usage Events:\n";
        for (auto& event : highCPUEvents) {
            out << event << "\n";
        }
    }
};

int main() {
    LogAnalyzer analyzer;
    cout << "Starting log analysis..." << endl;
    
    analyzer.analyzeAuthLog("auth.log");
    analyzer.analyzeSysLog("sys.log");
    
    analyzer.generateReport(cout);
    
    cout << "Log analysis complete." << endl;
    return 0;
}
