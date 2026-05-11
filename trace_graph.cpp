#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <functional>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <algorithm>
#include <chrono>
#include <cctype>
#include <string_view>
#include <queue>
#include <cstdlib>

// ==========================================
// 1. 基础工具与 ActivityRecord 定义
// ==========================================

int parse_int(const std::unordered_map<std::string, std::string>& args, const std::vector<std::string>& keys, const std::string& def) {
    for (const auto& k : keys) {
        if (args.count(k)) {
            try { return std::stoi(args.at(k)); } catch (...) {}
        }
    }
    try { return std::stoi(def); } catch (...) { return -1; }
}

class ActivityRecord {
public:
    uint64_t ts;      
    uint64_t dur;     
    std::string cat;  
    std::string name; 
    std::string ph;
    std::unordered_map<std::string, std::string> args; 

    ActivityRecord(uint64_t ts_, uint64_t dur_, const std::string& cat_, const std::string& name_, const std::string& ph_ = "X")
        : ts(ts_), dur(dur_), cat(cat_), name(name_), ph(ph_) {}

    virtual ~ActivityRecord() = default;

    static std::string escape_json(const std::string& input) {
        std::ostringstream oss;
        for (char c : input) {
            switch (c) {
                case '\\': oss << "\\\\"; break;
                case '"':  oss << "\\\""; break;
                case '\n': oss << "\\n";  break;
                case '\r': oss << "\\r";  break;
                case '\t': oss << "\\t";  break;
                default:   oss << c;
            }
        }
        return oss.str();
    }

    virtual void print(std::ostream& os) const {
        auto pid = parse_int(args, {"processId", "deviceId", "pid"}, "-1");
        auto tid = parse_int(args, {"threadId", "streamId", "tid"}, "-1");

        os << "  {\n";
        os << "    \"name\": \"" << escape_json(name) << "\",\n";
        if (!cat.empty()) os << "    \"cat\": \"" << escape_json(cat) << "\",\n";
        os << "    \"ph\": \"" << escape_json(ph) << "\",\n";
        os << "    \"ts\": " << ts << ",\n";
        if (dur > 0) os << "    \"dur\": " << dur << ",\n";
        os << "    \"pid\": " << pid << ",\n";
        os << "    \"tid\": " << tid << ",\n";
        os << "    \"args\": {";
        bool first = true;
        for (const auto& kv : args) {
            if (kv.first == "pid" || kv.first == "tid") continue;
            if (!first) os << ", ";
            os << "\"" << escape_json(kv.first) << "\": ";
            
            bool is_strict_num = false;
            if (!kv.second.empty() && (std::isdigit(kv.second[0]) || kv.second[0] == '-' || kv.second[0] == '+')) {
                try {
                    size_t pos = 0;
                    std::stod(kv.second, &pos);
                    if (pos == kv.second.length()) {
                        is_strict_num = true;
                    }
                } catch (...) {}
            }

            if (is_strict_num) {
                os << kv.second;
            } else {
                os << "\"" << escape_json(kv.second) << "\"";
            }
            first = false;
        }
        os << "}\n  }";
    }
};

class VirtualRecord : public ActivityRecord {
public:
    VirtualRecord(const std::string& api_name, uint64_t ts, uint64_t dur, const std::unordered_map<std::string, std::string>& args_)
        : ActivityRecord(ts, dur, "Virtual", api_name) {        
        args = args_;
    }
};

// ==========================================
// 2. 单遍 JSON 解析器 (TraceParser)
// ==========================================

class TraceParser {
    const char* p;
    const char* end;

    void skip_ws() {
        while (p < end && static_cast<unsigned char>(*p) <= ' ') p++;
    }

    std::string_view parse_string() {
        if (p >= end || *p != '"') return {};
        p++; 
        const char* start = p;
        while (p < end && *p != '"') {
            if (*p == '\\') p++; 
            p++;
        }
        std::string_view res(start, p - start);
        if (p < end) p++; 
        return res;
    }

    std::string_view parse_primitive() {
        const char* start = p;
        while (p < end && *p != ',' && *p != '}' && *p != ']' && static_cast<unsigned char>(*p) > ' ') {
            p++;
        }
        return std::string_view(start, p - start);
    }

    void skip_value() {
        skip_ws();
        if (p >= end) return;
        if (*p == '"') {
            parse_string();
        } else if (*p == '{') {
            p++; int depth = 1;
            while (p < end && depth > 0) {
                if (*p == '"') parse_string();
                else if (*p == '{') depth++;
                else if (*p == '}') depth--;
                else p++;
            }
        } else if (*p == '[') {
            p++; int depth = 1;
            while (p < end && depth > 0) {
                if (*p == '"') parse_string();
                else if (*p == '[') depth++;
                else if (*p == ']') depth--;
                else p++;
            }
        } else {
            parse_primitive();
        }
    }

public:
    void parse(const std::string& filename, std::vector<std::unique_ptr<ActivityRecord>>& records) {
        std::ifstream ifs(filename, std::ios::binary | std::ios::ate);
        if (!ifs.is_open()) {
            std::cerr << "Failed to open trace file: " << filename << std::endl;
            return;
        }
        size_t size = ifs.tellg();
        ifs.seekg(0, std::ios::beg);
        std::string buffer(size, '\0');
        if (!ifs.read(&buffer[0], size)) return;

        p = buffer.data();
        end = p + size;

        while (p < end) {
            skip_ws();
            if (p >= end) break;
            
            if (*p != '{') { p++; continue; }
            p++; 

            std::string name, cat, ph;
            double ts = 0, dur = 0;
            std::string pid = "-1", tid = "-1";
            std::unordered_map<std::string, std::string> args;
            bool is_valid_event = false;

            while (p < end) {
                skip_ws();
                if (p >= end || *p == '}') {
                    if (p < end) p++;
                    break;
                }

                if (*p == '"') {
                    std::string_view key = parse_string();
                    skip_ws();
                    if (p < end && *p == ':') p++;
                    skip_ws();

                    if (key == "name") {
                        name = std::string(parse_string());
                    } else if (key == "cat") {
                        cat = std::string(parse_string());
                    } else if (key == "ph") {
                        ph = std::string(parse_string());
                        is_valid_event = true;
                    } else if (key == "ts") {
                        if (*p == '"') ts = std::stod(std::string(parse_string()));
                        else ts = std::stod(std::string(parse_primitive()));
                    } else if (key == "dur") {
                        if (*p == '"') dur = std::stod(std::string(parse_string()));
                        else dur = std::stod(std::string(parse_primitive()));
                    } else if (key == "pid") {
                        if (*p == '"') pid = std::string(parse_string());
                        else pid = std::string(parse_primitive());
                    } else if (key == "tid") {
                        if (*p == '"') tid = std::string(parse_string());
                        else tid = std::string(parse_primitive());
                    } else if (key == "args" && *p == '{') {
                        p++; 
                        while (p < end) {
                            skip_ws();
                            if (p >= end || *p == '}') {
                                if (p < end) p++;
                                break;
                            }
                            if (*p == '"') {
                                std::string_view arg_key = parse_string();
                                skip_ws();
                                if (p < end && *p == ':') p++;
                                skip_ws();
                                std::string_view arg_val;
                                if (*p == '"') arg_val = parse_string();
                                else arg_val = parse_primitive();
                                args[std::string(arg_key)] = std::string(arg_val);
                            }
                            skip_ws();
                            if (p < end && *p == ',') p++;
                        }
                    } else {
                        skip_value(); 
                    }
                } else {
                    p++;
                }

                skip_ws();
                if (p < end && *p == ',') p++; 
            }

            if (is_valid_event && (ph == "X" || ph == "B" || ph == "E" || ph == "s" || ph == "t" || ph == "M") && (name != "Free") && (name != "Computing") && (name != "Communication") && (name != "Communication(Not Overlapped)")) {
                auto record = std::make_unique<ActivityRecord>(static_cast<uint64_t>(ts), static_cast<uint64_t>(dur), cat, name, ph);
                record->args = std::move(args);
                record->args["pid"] = pid;
                record->args["tid"] = tid;
                records.push_back(std::move(record));
            }
        }
    }
};

void parse_trace_json(const std::string& filename, std::vector<std::unique_ptr<ActivityRecord>>& records) {
    TraceParser parser;
    parser.parse(filename, records);
}

// ==========================================
// 辅助函数：将解析出的记录原样导出
// ==========================================
void export_raw_trace(const std::string& filename, const std::vector<std::unique_ptr<ActivityRecord>>& records) {
    std::ofstream ofs(filename);
    if (!ofs.is_open()) {
        std::cerr << "Failed to open " << filename << " for writing raw trace." << std::endl;
        return;
    }
    ofs << "{\n  \"traceEvents\": [\n";
    bool first = true;
    for (const auto& rec : records) {
        if (rec->ts == 0 || !(rec->dur)) continue;
        if (!first) ofs << ",\n";
        rec->print(ofs);
        first = false;
    }
    ofs << "\n  ]\n}\n";
}

// ==========================================
// 3. 图结构定义 (DAGNode, DAGEdge, DAGGraph)
// ==========================================

enum class DAGEdgeType {
    Sequential, Stream, Correlation, Sync, NCCL, Virtual, Custom
};

struct DAGEdge {
    size_t src;
    size_t dst;
    DAGEdgeType type;
    DAGEdge(size_t s, size_t d, DAGEdgeType t) : src(s), dst(d), type(t) {}
};

struct DAGNode {
    size_t id;
    size_t gpuflag;
    std::unordered_map<std::string, std::string> args;
    DAGNode(size_t id_, size_t flag_, const std::unordered_map<std::string, std::string>& args_ = {})
        : id(id_), gpuflag(flag_), args(args_) {}
};

class DAGGraph {
public:
    std::vector<DAGNode> nodes;
    std::vector<DAGEdge> edges;
    std::vector<std::unique_ptr<ActivityRecord>> records;

    int gpu_id = 0;
    
    std::unordered_set<std::string> cputid;
    std::unordered_map<std::string, std::vector<size_t>> connectionid2nodeid;
    std::unordered_map<std::string, std::vector<size_t>> correlationid2nodeid;
    std::vector<size_t> nodeid2recid;
    std::unordered_map<std::string, std::vector<size_t>> threadid2nodeid;

    std::vector<size_t> hcclkernel2nodeid;
    
    // Ascend Event tracking
    std::vector<size_t> event_record_nodes;
    std::vector<size_t> event_wait_nodes;
    std::vector<size_t> stream_sync_nodes;
    std::vector<size_t> notify_record_nodes;
    std::vector<size_t> notify_wait_nodes;
    std::vector<size_t> model_execute_nodes;

    std::unordered_map<std::string, std::vector<size_t>> eventId2nodeid;
    std::unordered_map<std::string, std::string> rawstream2stream;

    // Simulation states
    std::unordered_map<size_t, size_t> critical_pred;

    static DAGGraph from_records(std::vector<std::unique_ptr<ActivityRecord>>&& records, int gpu_id_ = 0);
    static DAGGraph merge_graphs(std::vector<DAGGraph>& graphs);

    void graphinit();
    void addSequentialEdges();
    void addCorrelationEdges();
    
    void joinEvent();
    void joinSync();
    void blockinganalysis();
    
    void addEdge(size_t node1, size_t node2, DAGEdgeType type);
    size_t createVirtual(std::string type, size_t recid);
    
    void opt_scale(const std::string& name, double scale); // 新增的方法声明
    
    void simulation();
    void to_chrome_tracing_json(const std::string& filename, bool concise = false);
};

// 预处理 records
DAGGraph DAGGraph::from_records(std::vector<std::unique_ptr<ActivityRecord>>&& in_records, int gpu_id_) {
    DAGGraph g;
    g.gpu_id = gpu_id_;
    bool debug_mode = (std::getenv("DEBUG_TRACE") != nullptr);

    // 0. 预处理：合并拥有相同 ts 和 dur 的三元组事件
    std::unordered_map<std::string, std::vector<size_t>> ts_dur_groups;
    for (size_t i = 0; i < in_records.size(); ++i) {
        std::string key = std::to_string(in_records[i]->ts) + "_" + std::to_string(in_records[i]->dur);
        ts_dur_groups[key].push_back(i);
    }

    std::vector<bool> to_delete(in_records.size(), false);
    for (auto& kv : ts_dur_groups) {
        auto& indices = kv.second;
        if (indices.size() > 1) {
            size_t npu_idx = static_cast<size_t>(-1);
            for (size_t idx : indices) {
                if (in_records[idx]->args.count("Physic Stream Id")) {
                    npu_idx = idx;
                    break;
                }
            }
            if (npu_idx != static_cast<size_t>(-1)) {
                for (size_t idx : indices) {
                    if (idx != npu_idx) {
                        for (const auto& arg_kv : in_records[idx]->args) {
                            in_records[npu_idx]->args[arg_kv.first] = arg_kv.second;
                        }
                        std::string tid = "-1";
                        if (in_records[idx]->args.count("tid")) tid = in_records[idx]->args.at("tid");
                        if (tid == "0") {
                            in_records[npu_idx]->name = in_records[idx]->name;
                        }
                        to_delete[idx] = true;
                    }
                }
            }
        }
    }

    std::vector<std::unique_ptr<ActivityRecord>> merged_records;
    for (size_t i = 0; i < in_records.size(); ++i) {
        if (!to_delete[i]) {
            merged_records.push_back(std::move(in_records[i]));
        }
    }
    in_records = std::move(merged_records);

    // 1. 按照开始时间排序
    std::sort(in_records.begin(), in_records.end(), [](const std::unique_ptr<ActivityRecord>& a, const std::unique_ptr<ActivityRecord>& b) {
        if (a->ts != b->ts) return a->ts < b->ts;
        return a->dur > b->dur;
    });

    // 2. 按照线程分组，并提前将 CPU 事件合并到同一个逻辑组中
    std::unordered_map<std::string, std::vector<size_t>> tid_to_idx;
    std::unordered_set<std::string> cpu_tids;

    for (size_t i = 0; i < in_records.size(); ++i) {
        auto& r = in_records[i];
        
        bool is_npu = false;
        if (r->args.count("Physic Stream Id")) {
            is_npu = true;
        } else if (r->cat == "Kernel" || r->cat == "cpu_op") {
            if (r->args.count("streamId")) is_npu = true;
        }

        std::string group_key;
        if (is_npu) {
            if (r->args.count("streamId")) group_key = r->args.at("streamId");
            else if (r->args.count("Physic Stream Id")) group_key = r->args.at("Physic Stream Id");
            else group_key = "NPU_UNKNOWN";
        } else {
            group_key = "CPU_MERGED"; 
        }
        
        tid_to_idx[group_key].push_back(i);

        if (!is_npu && r->ts) cpu_tids.insert(group_key);
    }

    // 3. 识别叶子节点，并传递父节点信息
    std::vector<bool> is_leaf(in_records.size(), true);
    std::vector<bool> is_discarded(in_records.size(), false);
    std::vector<bool> is_enqueue_node(in_records.size(), false); // 记录是否为 enqueue 节点
    std::unordered_set<std::string> seen_corr_ids;

    for (auto& kv : tid_to_idx) {
        const std::string& tid = kv.first;
        auto& indices = kv.second;
        
        if (cpu_tids.count(tid)) {
            std::vector<size_t> stack_idx;
            for (size_t i = 0; i < indices.size(); ++i) {
                size_t curr_idx = indices[i];
                auto& curr_rec = in_records[curr_idx];

                if (curr_rec->args.count("correlation_id")) {
                    std::string cid = curr_rec->args.at("correlation_id");
                    if (seen_corr_ids.count(cid) == 0) {
                        is_enqueue_node[curr_idx] = true;
                        seen_corr_ids.insert(cid);
                    }
                }

                while (!stack_idx.empty()) {
                    size_t top_idx = stack_idx.back();
                    auto& top_rec = in_records[top_idx];
                    
                    double curr_end_threshold = curr_rec->ts + curr_rec->dur * 0.5;
                    double top_end = top_rec->ts + top_rec->dur;

                    if (top_end > curr_end_threshold) {
                        if (top_rec->name == "Node@launch") {
                            is_discarded[curr_idx] = true;
                            break;
                        }
                        
                        if (is_enqueue_node[top_idx]) {
                            is_discarded[curr_idx] = true;
                            break;
                        }

                        if (curr_rec->name.rfind("Runtime@", 0) == 0) {
                            is_discarded[curr_idx] = true;
                            break;
                        }
                        if (top_rec->name != "AscendCL@aclrtRecordEvent")
                            is_leaf[top_idx] = false;
                        if (top_rec->args.count("correlation_id") && !curr_rec->args.count("correlation_id")) {
                            curr_rec->args["correlation_id"] = top_rec->args.at("correlation_id");
                        }
                        break;
                    } else {
                        stack_idx.pop_back();
                    }
                }

                if (is_discarded[curr_idx]) continue;

                if (!stack_idx.empty()) {
                    std::string parent_seq = "";
                    for (size_t j = 0; j < stack_idx.size(); ++j) {
                        size_t p_idx = stack_idx[j];
                        auto& p_rec = in_records[p_idx];
                        if (j > 0) parent_seq += " -> ";
                        parent_seq += p_rec->name + "(" + std::to_string(p_idx) + ")";
                    }
                    curr_rec->args["parent_seq"] = parent_seq;
                }

                stack_idx.push_back(curr_idx);
            }
        }
    }

    // 4. 过滤 records，只保留真正的叶子节点
    std::vector<std::unique_ptr<ActivityRecord>> filtered_records;
    for (size_t i = 0; i < in_records.size(); ++i) {
        if (is_leaf[i] && !is_discarded[i]) {
            filtered_records.push_back(std::move(in_records[i]));
        }
    }

    g.records = std::move(filtered_records);
    
    if (debug_mode) {
        std::string out_name = "debug_1_leaf_nodes_" + std::to_string(gpu_id_) + ".json";
        export_raw_trace(out_name, g.records);
        std::cout << "[DEBUG] Exported leaf nodes to " << out_name << std::endl;
    }

    g.graphinit();
    g.addCorrelationEdges();
    g.addSequentialEdges();
    if (debug_mode) {
        g.simulation();
        std::string out_name = "debug_3_sequential_edges_" + std::to_string(gpu_id_) + ".json";
        g.to_chrome_tracing_json(out_name, true); 
        std::cout << "[DEBUG] Exported sequential edges graph to " << out_name << std::endl;
    }
    g.joinEvent();
    g.blockinganalysis();
    if (debug_mode) {
        g.simulation();
        std::string out_name = "debug_5_blocking_edges_" + std::to_string(gpu_id_) + ".json";
        g.to_chrome_tracing_json(out_name, true); 
        std::cout << "[DEBUG] Exported blocking edges graph to " << out_name << std::endl;
    }
    g.joinSync();
    
    return g;
}

void DAGGraph::graphinit() {
    nodes.clear();
    edges.clear();
    
    std::string cpu_merged_pid = "-1";
    std::string cpu_merged_tid = "-1";

    for (size_t i = 0; i < records.size(); i++) {
        const auto& r = records[i];
        size_t node_id = nodes.size();
        size_t flag = -1;
        
        if (r->args.count("Physic Stream Id")) {
            try { flag = std::stoi(r->args.at("Physic Stream Id")); } catch (...) { flag = 1; }
        } else if (r->cat == "Kernel" || r->cat == "cpu_op") {
            if (r->args.count("streamId")) {
                try { flag = std::stoi(r->args.at("streamId")); } catch (...) {}
            } else if (r->args.count("tid")) {
                flag = -1; 
            }
        }
        
        nodes.emplace_back(node_id, flag);

        if (r->args.count("parent_seq")) {
            nodes.back().args["parent_seq"] = r->args.at("parent_seq");
        }

        std::string tid = "-1";
        if (r->args.count("tid")) tid = r->args.at("tid");
        else if (r->args.count("streamId")) tid = r->args.at("streamId");

        std::string pid = "-1";
        if (r->args.count("pid")) pid = r->args.at("pid");
        else if (r->args.count("processId")) pid = r->args.at("processId");
        else if (r->args.count("deviceId")) pid = r->args.at("deviceId");
        
        if (flag == -1) {
            if (cpu_merged_pid == "-1") {
                cpu_merged_pid = pid;
                cpu_merged_tid = tid;
            }
            threadid2nodeid["CPU_MERGED"].emplace_back(node_id);
            cputid.insert("CPU_MERGED");
            nodes.back().args["sim_pid"] = cpu_merged_pid;
            nodes.back().args["sim_tid"] = cpu_merged_tid;
        } else {
            threadid2nodeid[tid].emplace_back(node_id);
        }

        if (r->args.count("connection_id")) {
            connectionid2nodeid[r->args.at("connection_id")].emplace_back(node_id);
        }
        if (r->args.count("correlation_id")) {
            correlationid2nodeid[r->args.at("correlation_id")].emplace_back(node_id);
        }

        if (flag != -1 && (r->name.find("hcom") != std::string::npos || r->name.find("HCCL") != std::string::npos || r->name.find("hccl") != std::string::npos)) {
            hcclkernel2nodeid.emplace_back(node_id);
        }

        if (r->name == "EVENT_RECORD") {
            event_record_nodes.push_back(node_id);
        } else if (r->name == "EVENT_WAIT") {
            r->ts += 1;
            r->dur -= 1;
            event_wait_nodes.push_back(node_id);
        } else if (r->name == "AscendCL@aclrtSynchronizeStream") {
            stream_sync_nodes.push_back(node_id);
        } else if (r->name == "NOTIFY_RECORD") {
            notify_record_nodes.push_back(node_id);
        } else if (r->name == "NOTIFY_WAIT") {
            // notify_wait_nodes.push_back(node_id);
        } else if (r->name == "MODEL_EXECUTE") {
            model_execute_nodes.push_back(node_id);
        }

        nodeid2recid.emplace_back(i);
    }
}

void DAGGraph::addCorrelationEdges() {
    for (auto& p : correlationid2nodeid) {
        auto& nodeidlist = p.second;
        if (nodeidlist.size() <= 1) continue;
        std::sort(nodeidlist.begin(), nodeidlist.end(),
        [this](const size_t& a, const size_t& b) {
            if (records[nodeid2recid[a]]->ts != records[nodeid2recid[b]]->ts)
                return records[nodeid2recid[a]]->ts < records[nodeid2recid[b]]->ts;
            return a < b;
        });
        
        for (size_t i = 1; i < nodeidlist.size(); ++i) {
            records[nodeid2recid[nodeidlist[i]]]->args["launchts"] = std::to_string(records[nodeid2recid[nodeidlist[0]]]->ts);
            addEdge(nodeidlist[i-1], nodeidlist[i], DAGEdgeType::Correlation);
        }
    }

    for (auto& p : connectionid2nodeid) {
        auto& nodeidlist = p.second;
        if (nodeidlist.size() <= 1 || (nodeidlist.size() >= 3 && records[nodeid2recid[nodeidlist[0]]]->name != "Node@launch")) continue;
        std::sort(nodeidlist.begin(), nodeidlist.end(),
        [this](const size_t& a, const size_t& b) {
            if (records[nodeid2recid[a]]->ts != records[nodeid2recid[b]]->ts)
                return records[nodeid2recid[a]]->ts < records[nodeid2recid[b]]->ts;
            return a < b;
        });
        
        uint64_t launchts = records[nodeid2recid[nodeidlist[0]]]->ts;
        for (size_t i = 0; i < nodeidlist.size(); ++i) {
            records[nodeid2recid[nodeidlist[i]]]->args["launchts"] = std::to_string(launchts);
        }

        for (size_t i = 1; i < nodeidlist.size(); ++i) {
            addEdge(nodeidlist[i-1], nodeidlist[i], DAGEdgeType::Correlation);
        }
    }
}

void DAGGraph::addSequentialEdges() {
    for (auto& p : threadid2nodeid) {
        auto& nodeidlist = p.second;
        bool is_cpu = cputid.count(p.first) > 0;

        std::sort(nodeidlist.begin(), nodeidlist.end(),
            [this](const size_t& a, const size_t& b) {
                if (records[nodeid2recid[a]]->ts != records[nodeid2recid[b]]->ts)
                    return records[nodeid2recid[a]]->ts < records[nodeid2recid[b]]->ts;
                return a < b;
            }
        );
        
        if (nodeidlist.empty()) continue;

        nodes[nodeidlist[0]].args["time"] = std::to_string(records[nodeid2recid[nodeidlist[0]]]->dur);
        nodes[nodeidlist[0]].args["ori_time"] = nodes[nodeidlist[0]].args["time"]; // 新增: 保存原始时间
        nodes[nodeidlist[0]].args["tid"] = p.first;
        if (!is_cpu) nodes[nodeidlist[0]].args["gpuid"] = std::to_string(gpu_id);

        for (size_t i = 1; i < nodeidlist.size(); ++i) {
            auto &r = records[nodeid2recid[nodeidlist[i]]];
            nodes[nodeidlist[i]].args["cat"] = r->cat;
            nodes[nodeidlist[i]].args["name"] = r->name;
            nodes[nodeidlist[i]].args["time"] = std::to_string(r->dur);
            nodes[nodeidlist[i]].args["ori_time"] = nodes[nodeidlist[i]].args["time"]; // 新增: 保存原始时间
            nodes[nodeidlist[i]].args["tid"] = p.first;
            if (!is_cpu) nodes[nodeidlist[i]].args["gpuid"] = std::to_string(gpu_id);

            if (is_cpu) {
                auto &ts1 = records[nodeid2recid[nodeidlist[i-1]]]->ts;
                auto &dur1 = records[nodeid2recid[nodeidlist[i-1]]]->dur;
                uint64_t cpu_interval = (r->ts > ts1 + dur1) ? (r->ts - (ts1 + dur1)) : 0;
                nodes[nodeidlist[i-1]].args["cpuinterval"] = std::to_string(cpu_interval);
            }
            
            addEdge(nodeidlist[i-1], nodeidlist[i], DAGEdgeType::Sequential);

            auto &prev = records[nodeid2recid[nodeidlist[i-1]]];

            if (r->name == "NOTIFY_WAIT" && prev->name == "MODEL_EXECUTE") {
                notify_wait_nodes.push_back(nodeidlist[i]);
            }

            if ((prev->name.find("hcom") != std::string::npos || prev->name.find("HCCL") != std::string::npos || prev->name.find("hccl") != std::string::npos) && !is_cpu) {
                nodes[nodeidlist[i-1]].args["hccl_sync"] = std::to_string(nodeidlist[i]);
            }
        }
    }
}

void DAGGraph::addEdge(size_t node1, size_t node2, DAGEdgeType type) {
    edges.emplace_back(node1, node2, type);
}

size_t DAGGraph::createVirtual(std::string type, size_t recid) {
    std::unordered_map<std::string, std::string> args;
    records.emplace_back(std::make_unique<VirtualRecord>(type, 0, 1, args));
    size_t node_id = nodes.size();
    nodes.emplace_back(node_id, gpu_id);
    nodeid2recid.emplace_back(records.size()-1);
    records[recid]->args["virtualId"] = std::to_string(node_id);
    return node_id;
}

void DAGGraph::joinEvent() {
    for (size_t node_id : event_record_nodes) {
        auto connlist = connectionid2nodeid[records[nodeid2recid[node_id]]->args["connection_id"]];
        auto cpu_node_id = connlist[0];
        auto& rec = records[nodeid2recid[cpu_node_id]];
        auto& rec_npu = records[nodeid2recid[node_id]];
        // std::cout << "CONNLIST: " << records[nodeid2recid[node_id]]->args["connection_id"] << " " << connlist.size() << " " << rec->name << std::endl;
        
        rawstream2stream[rec->args["Raw Stream"]] = rec_npu->args["Physic Stream Id"];
        std::string eid = "0";
        if (rec->args.count("Event Id")) eid = rec->args["Event Id"];
        eventId2nodeid[eid].push_back(node_id);
    }
    for (auto& p : eventId2nodeid) {
        // std::cout << "Event Id: " << p.first << " " << p.second.size() << std::endl;
        std::sort(p.second.begin(), p.second.end(), [&](size_t a, size_t b) {
            return records[nodeid2recid[a]]->ts < records[nodeid2recid[b]]->ts;
        });
    }

    std::sort(notify_record_nodes.begin(), notify_record_nodes.end(), [&](size_t a, size_t b) {
        return records[nodeid2recid[a]]->ts < records[nodeid2recid[b]]->ts;
    });
}

void DAGGraph::joinSync() {
    for (size_t node_id : stream_sync_nodes) {
        records[nodeid2recid[node_id]]->dur = 10;
        nodes[node_id].args["time"] = "10";
        nodes[node_id].args["ori_time"] = "10"; // 新增: 保存原始时间
    }
    for (size_t node_id : event_wait_nodes) {
        records[nodeid2recid[node_id]]->dur = 10;
        nodes[node_id].args["time"] = "10";
        nodes[node_id].args["ori_time"] = "10"; // 新增: 保存原始时间
    }
    for (size_t node_id : notify_wait_nodes) {
        records[nodeid2recid[node_id]]->dur = 10;
        nodes[node_id].args["time"] = "10";
        nodes[node_id].args["ori_time"] = "10"; // 新增: 保存原始时间
    }
}

void DAGGraph::blockinganalysis() {
    // StreamWaitEvent
    for (size_t node_id : event_wait_nodes) {
        auto cpu_node_id = connectionid2nodeid[records[nodeid2recid[node_id]]->args["connection_id"]][0];
        auto& rec = records[nodeid2recid[cpu_node_id]];
        auto& rec_npu = records[nodeid2recid[node_id]];
        
        std::string eid = "0";
        if (rec->args.count("Event Id")) eid = rec->args["Event Id"];

        if (eventId2nodeid.count(eid)) {
            auto& list = eventId2nodeid[eid];
            auto it = std::upper_bound(list.begin(), list.end(), rec_npu->ts + rec_npu->dur - 0.1, [&](uint64_t val, size_t n) {
                return val < records[nodeid2recid[n]]->ts;
            });
            if (it != list.begin()) {
                --it;
                while (it != list.begin() && nodes[node_id].args["tid"] == nodes[*it].args["tid"]){
                    --it;
                }
                addEdge(*it, node_id, DAGEdgeType::Sync);
            }
        }
    }

    // Notify Wait When Finish Model Execute 
    for (size_t node_id : notify_wait_nodes) {
        auto& wait_rec = records[nodeid2recid[node_id]];
        uint64_t wait_end = wait_rec->ts + wait_rec->dur;
        
        auto it = std::upper_bound(notify_record_nodes.begin(), notify_record_nodes.end(), wait_end-200,
            [&](uint64_t val, size_t n) {
                return val < records[nodeid2recid[n]]->ts;
            });
            
        if (it != notify_record_nodes.begin()) {
            --it;
            addEdge(*it, node_id, DAGEdgeType::Sync);
            // std::cout << wait_end << " " << records[nodeid2recid[*it]]->ts << std::endl;
        }
    }

    
    // Model Execute Asynchronize
    for (size_t me_node : model_execute_nodes) {
        auto& me_rec = records[nodeid2recid[me_node]];
        uint64_t me_start = me_rec->ts;
        uint64_t nw_end = me_start;
        
        for (size_t nw_node : notify_wait_nodes) {
            auto& nw_rec = records[nodeid2recid[nw_node]];
            if (nw_rec->ts >= me_start) {
                if (nw_end == me_start || (nw_rec->ts + nw_rec->dur) < nw_end) {
                    nw_end = nw_rec->ts + nw_rec->dur;
                }
            }
        }
        if (nw_end > me_start) {
            for (const auto& [tid, nlist] : threadid2nodeid) {
                if (cputid.count(tid) || tid == me_rec->args["tid"]) continue; 
                for (size_t n : nlist) {
                    auto& n_rec = records[nodeid2recid[n]];
                    if (n_rec->ts >= me_start && n_rec->ts <= nw_end) {
                        addEdge(me_node, n, DAGEdgeType::Sync);
                        break; 
                    }
                }
            }
        }
    }

    // StreamSynchronize
    for (size_t node_id : stream_sync_nodes) {
        auto& rec = records[nodeid2recid[node_id]];
        std::string sid = "-1";
        if (rec->args.count("streamId")) sid = rec->args["streamId"];
        else if (rec->args.count("stream id")) sid = rec->args["stream id"];
        else if (rec->args.count("Physic Stream Id")) sid = rec->args["Physic Stream Id"];
        else if (rec->args.count("Raw Stream")) sid = rawstream2stream[rec->args["Raw Stream"]];
        
        
        std::vector<std::string> target_streams;
        if (sid != "-1" && threadid2nodeid.count(sid)) {
            target_streams.push_back(sid);
        } else if (sid == "-1") {
            // 如果没有找到指定的 streamId，则默认 wait 所有的 NPU stream
            for (const auto& kv : threadid2nodeid) {
                if (cputid.count(kv.first) == 0) { // 排除 CPU 侧的 thread
                    target_streams.push_back(kv.first);
                }
            }
        }

        for (const std::string& target_sid : target_streams) {
            auto& list = threadid2nodeid[target_sid];
            
            // 使用 lower_bound 寻找第一个 n_launchts >= rec->ts 的事件
            auto it = std::lower_bound(list.begin(), list.end(), rec->ts, [&](size_t n, uint64_t val) {
                auto& n_rec = records[nodeid2recid[n]];
                uint64_t n_launchts = n_rec->ts; // 默认回退到 NPU 事件本身的 ts
                if (n_rec->args.count("launchts")) {
                    try { n_launchts = std::stoull(n_rec->args.at("launchts")); } catch(...) {}
                }
                // 保持严格小于，这样 lower_bound 找到的就是第一个 >= val 的位置
                return n_launchts < val; 
            });
            

            // 如果 it 不是 begin()，说明前面至少有一个事件满足 n_launchts < rec->ts
            if (it != list.begin()) {
                --it; // 退一步，拿到最后一个 n_launchts < rec->ts 的事件
                addEdge(*it, node_id, DAGEdgeType::Sync);
            }
        }
    }


}

void DAGGraph::opt_scale(const std::string& name, double scale) {
    for (auto& node : nodes) {
        if (node.id >= nodeid2recid.size()) continue;
        auto& rec = records[nodeid2recid[node.id]];
        
        // 如果事件名包含传入的 name 字符串
        if (rec->name.find(name) != std::string::npos) {
            if (node.args.count("ori_time")) {
                try {
                    uint64_t ori_time = std::stoull(node.args["ori_time"]);
                    uint64_t new_time = static_cast<uint64_t>(ori_time * scale);
                    // IF TOO SMALL HERE
                    if (ori_time >= 3000)
                        new_time = static_cast<uint64_t>((ori_time-3000) * scale + 3000);
                    else
                        new_time = ori_time;
                    // IF CPU NODE
                    if (node.args.find("cpuinterval") != node.args.end()){
                        new_time += std::stoull(node.args["cpuinterval"]);
                    }
                    node.args["time"] = std::to_string(new_time);
                } catch (...) {
                }
            }
        }
    }
}
void DAGGraph::simulation() {
    critical_pred.clear();
    std::unordered_map<size_t, std::vector<size_t>> temp_edge_dict;
    std::unordered_map<size_t, int> temp_node_incount;
    std::unordered_map<size_t, uint64_t> complete_time;
    
    // 新增：用于记录边类型的映射表 src -> (dst -> type)
    std::unordered_map<size_t, std::unordered_map<size_t, DAGEdgeType>> edge_type_map;
    
    std::queue<size_t> Q;

    for (const auto& edge : edges) {
        temp_edge_dict[edge.src].push_back(edge.dst);
        temp_node_incount[edge.dst]++;
        // 记录边的类型
        edge_type_map[edge.src][edge.dst] = edge.type;
    }

    for (const auto& v : nodes) {
        if (temp_node_incount.count(v.id) == 0) {
            temp_node_incount[v.id] = 0;
            Q.push(v.id);
        }
        complete_time[v.id] = 0;
        critical_pred[v.id] = static_cast<size_t>(-1);
    }

    uint64_t e2e = 0;
    size_t count = 0;

    while (!Q.empty()) {
        count++;
        size_t u = Q.front(); Q.pop();
        
        uint64_t node_time = 0;
        if (nodes[u].args.count("time")) {
            try { node_time = std::stoull(nodes[u].args["time"]); } catch(...) {}
        }
        complete_time[u] = node_time;

        if (critical_pred[u] != static_cast<size_t>(-1)) {
            complete_time[u] += complete_time[critical_pred[u]];
        }

        if (nodes[u].args.find("cpuinterval") != nodes[u].args.end()) {
            size_t v = critical_pred[u];
            if (v != static_cast<size_t>(-1) && nodes[v].args.find("cpuinterval") != nodes[v].args.end()) {
                try {
                    if (std::stoull(nodes[v].args["cpuinterval"]) <= 1000000000000ull){
                        complete_time[u] += std::stoull(nodes[v].args["cpuinterval"]);                    
                    }
                } catch (...) {}
            }
        }

        if (critical_pred[u] != static_cast<size_t>(-1) && 
            nodes[u].args["tid"] == nodes[critical_pred[u]].args["tid"] && 
            !cputid.count(nodes[u].args["tid"]) && 
            nodes[u].args.find("gpuid") != nodes[u].args.end()) {
            complete_time[u] += 1.2; 
        }
        
        nodes[u].args["simulationtime"] = std::to_string(complete_time[u] - node_time);
        if (complete_time[u] > e2e) e2e = complete_time[u];

        for (size_t v : temp_edge_dict[u]) {
            uint64_t candidate_time = complete_time[u];
            if (critical_pred[v] == static_cast<size_t>(-1) || candidate_time > complete_time[critical_pred[v]]) {
                critical_pred[v] = u;
            }
            temp_node_incount[v]--;
            if (temp_node_incount[v] == 0) {
                Q.push(v);
            }
        }
    }

    // 环检测与输出逻辑
    if (count < nodes.size()) {
        std::cerr << "[WARNING] Cycle detected in DAG! Processed " << count << " out of " << nodes.size() << " nodes." << std::endl;
        
        // 使用 DFS 寻找真正的环
        // 状态记录: 0=未访问, 1=正在访问(在当前DFS路径中), 2=已完全访问
        std::unordered_map<size_t, int> visit_state; 
        std::vector<size_t> path_stack;
        std::vector<size_t> cycle_path;

        // 定义 DFS 函数
        std::function<bool(size_t)> dfs = [&](size_t u) -> bool {
            visit_state[u] = 1;
            path_stack.push_back(u);

            for (size_t v : temp_edge_dict[u]) {
                // 忽略已经被拓扑排序处理掉的节点（入度为0的正常节点）
                if (temp_node_incount[v] == 0) continue;

                if (visit_state[v] == 0) {
                    if (dfs(v)) return true;
                } else if (visit_state[v] == 1) {
                    // 找到环！节点 v 已经在当前的访问路径中
                    auto it = std::find(path_stack.begin(), path_stack.end(), v);
                    if (it != path_stack.end()) {
                        cycle_path.assign(it, path_stack.end());
                    }
                    return true;
                }
            }

            visit_state[u] = 2;
            path_stack.pop_back();
            return false;
        };

        // 对所有剩余入度 > 0 的节点尝试 DFS
        for (const auto& pair : temp_node_incount) {
            if (pair.second > 0 && visit_state[pair.first] == 0) {
                if (dfs(pair.first)) {
                    break; // 找到一个环就停止
                }
            }
        }

        // 输出环的详细信息
        if (!cycle_path.empty()) {
            std::cerr << "\n========== EXACT CYCLE DETAILS ==========\n";
            for (size_t i = 0; i < cycle_path.size(); ++i) {
                size_t curr_node = cycle_path[i];
                // 环的下一个节点（最后一个节点指向环的起点）
                size_t next_node = (i + 1 < cycle_path.size()) ? cycle_path[i + 1] : cycle_path[0];
                
                auto& rec = records[nodeid2recid[curr_node]];
                
                std::string conn_id = "N/A";
                if (rec->args.count("connection_id")) {
                    conn_id = rec->args["connection_id"];
                }

                // 获取边类型
                DAGEdgeType edge_type = edge_type_map[curr_node][next_node];
                if (i >= 4 && i < cycle_path.size()-4 && edge_type != DAGEdgeType::Sync) continue;
                std::cerr << "[Node] ID: " << curr_node 
                          << " | Name: " << rec->name 
                          << " | connection_id: " << conn_id 
                          << " | ts: " << rec->ts 
                          << " | pid: " << rec->args["tid"] 
                          << " | dur: " << rec->dur << "\n"
                          << "   | \n"
                          << "   V (Edge Type: " << static_cast<int>(edge_type) << ")\n";
            }
            std::cerr << "[Node] ID: " << cycle_path[0] << " (Cycle completes here)\n";
            std::cerr << "=========================================\n";
        } else {
            std::cerr << "Failed to extract cycle path (this shouldn't happen if count < nodes.size()).\n";
        }

        exit(1);
    }
    
    std::cout << "Simulation completed. End-to-End time: " << e2e << " ns. Processed nodes: " << count << ". Processed edges: " << edges.size() << std::endl;
}

DAGGraph DAGGraph::merge_graphs(std::vector<DAGGraph>& graphs) {
    if (graphs.empty()) return DAGGraph();
    if (graphs.size() == 1) return std::move(graphs[0]);

    DAGGraph merged_graph;
    std::vector<size_t> node_offsets(graphs.size() + 1, 0);
    std::unordered_map<std::string, std::unordered_map<int, std::vector<size_t>>> hccl_comm_groups;

    for (size_t gid = 0; gid < graphs.size(); ++gid) {
        auto& g = graphs[gid];
        size_t offset = node_offsets[gid];
        node_offsets[gid + 1] = offset + g.nodes.size();

        for (auto& node : g.nodes) {
            DAGNode new_node = node;
            new_node.id += offset;
            merged_graph.nodes.push_back(std::move(new_node));
        }

        for (auto& edge : g.edges) {
            merged_graph.edges.emplace_back(edge.src + offset, edge.dst + offset, edge.type);
        }

        for (auto& rec : g.records) {
            merged_graph.records.push_back(std::move(rec));
        }
        for (auto recid : g.nodeid2recid) {
            merged_graph.nodeid2recid.push_back(recid + (offset == 0 ? 0 : merged_graph.records.size() - g.records.size()));
        }

        for (size_t local_node_id : g.hcclkernel2nodeid) {
            size_t global_node_id = local_node_id + offset;
            merged_graph.hcclkernel2nodeid.push_back(global_node_id);
            
            const auto& node = merged_graph.nodes[global_node_id];
            auto it = node.args.find("name");
            if (it != node.args.end()) {
                hccl_comm_groups[it->second][gid].push_back(global_node_id);
            }
        }

        for (const auto& tid : g.cputid) {
            merged_graph.cputid.insert(tid);
        }
    }

    for (const auto& [unique_id, gpu_comm_nodes] : hccl_comm_groups) {
        size_t max_comm_count = 0;
        for (const auto& [gpu_id, nodes] : gpu_comm_nodes) {
            max_comm_count = std::max(max_comm_count, nodes.size());
        }
        
        for (size_t comm_idx = 0; comm_idx < max_comm_count; comm_idx++) {
            std::vector<std::pair<int, size_t>> curr_comm_nodes;
            for (const auto& [gpu_id, nodes] : gpu_comm_nodes) {
                if (comm_idx < nodes.size()) {
                    curr_comm_nodes.push_back({gpu_id, nodes[comm_idx]});
                }
            }
            
            uint64_t min_comm_time = 0;
            for (const auto& [gpu_i, node_i] : curr_comm_nodes) {
                auto& node_i_ref = merged_graph.nodes[node_i];
                uint64_t time = 0;
                if (node_i_ref.args.count("time")) time = std::stoull(node_i_ref.args["time"]);
                if (min_comm_time == 0 || time < min_comm_time) min_comm_time = time;
                
                auto next_it = node_i_ref.args.find("hccl_sync");
                if (next_it == node_i_ref.args.end()) continue;
                
                size_t next_node_local = std::stoull(next_it->second);
                size_t next_node_global = next_node_local + node_offsets[gpu_i];
                
                for (const auto& [gpu_j, node_j] : curr_comm_nodes) {
                    if (gpu_i == gpu_j && node_i == node_j) continue;
                    merged_graph.edges.emplace_back(node_j, next_node_global, DAGEdgeType::NCCL);
                }
            }
            for (const auto& [gpu_i, node_i] : curr_comm_nodes) {
                merged_graph.nodes[node_i].args["time"] = std::to_string(min_comm_time);
            }
        }
    }

    return merged_graph;
}

void DAGGraph::to_chrome_tracing_json(const std::string& filename, bool concise) {
    std::ofstream ofs(filename);
    ofs << "{\n  \"traceEvents\": [\n";
    
    uint64_t real_min = 0;
    uint64_t real_max = 0;

    for (const auto& v : nodes) {
        if (v.id < nodeid2recid.size()) {
            int recid = nodeid2recid[v.id];
            auto ts = records[recid]->ts;
            if (real_min == 0 || ts < real_min) real_min = ts;
            if (ts > real_max) real_max = ts;
        }
    }
    std::cout << "Real End-to-End time: " << real_max - real_min << std::endl;
    
    return;

    bool first = true;
    for (const auto& node : nodes) {
        if (node.id >= nodeid2recid.size()) continue;

        auto &rec = records[nodeid2recid[node.id]];

        std::string final_pid = "-1";
        std::string final_tid = "-1";

        if (rec->args.count("processId")) final_pid = rec->args.at("processId");
        else if (rec->args.count("deviceId")) final_pid = rec->args.at("deviceId");
        else if (rec->args.count("pid")) final_pid = rec->args.at("pid");

        if (rec->args.count("threadId")) final_tid = rec->args.at("threadId");
        else if (rec->args.count("streamId")) final_tid = rec->args.at("streamId");
        else if (rec->args.count("tid")) final_tid = rec->args.at("tid");

        std::string args_str = "{";
        if (!concise) {
            std::unordered_map<std::string, std::string> merged_args = rec->args;
            for (const auto& kv : node.args) {
                merged_args[kv.first] = kv.second;
            }
            bool first_arg = true;
            for (const auto& kv : merged_args) {
                if (kv.first == "tid" || kv.first == "gpuid" || kv.first == "pid" || 
                    kv.first == "processId" || kv.first == "deviceId" || 
                    kv.first == "threadId" || kv.first == "streamId" ||
                    kv.first == "sim_pid" || kv.first == "sim_tid") continue;
                    
                if (!first_arg) args_str += ", ";
                args_str += "\"" + ActivityRecord::escape_json(kv.first) + "\": ";
                
                bool is_strict_num = false;
                if (!kv.second.empty() && (std::isdigit(kv.second[0]) || kv.second[0] == '-' || kv.second[0] == '+')) {
                    try {
                        size_t pos = 0;
                        std::stod(kv.second, &pos);
                        if (pos == kv.second.length()) is_strict_num = true;
                    } catch (...) {}
                }

                if (is_strict_num) args_str += kv.second;
                else args_str += "\"" + ActivityRecord::escape_json(kv.second) + "\"";
                first_arg = false;
            }
        }
        args_str += "}";
        
        uint64_t sim_time = rec->ts;
        if (sim_time == 0) continue;
        if (node.args.count("simulationtime")) {
            try { sim_time = std::stoull(node.args.at("simulationtime")) + real_min; } catch(...) {}
        }
        uint64_t dur = rec->dur;
        if (node.args.count("time")) {
            try { dur = std::stoull(node.args.at("time")); } catch(...) {}
        }

        if (!first) ofs << ",\n";
        first = false;

        // 真实时间线事件
        ofs << "    {\n"
            << "      \"name\": \"node_" << ActivityRecord::escape_json(rec->name) << "\",\n"
            << "      \"cat\": \"node_" << ActivityRecord::escape_json(rec->cat) << "\",\n"
            << "      \"ph\": \"X\",\n"
            << "      \"ts\": " << rec->ts << ",\n"
            << "      \"dur\": " << rec->dur << ",\n"
            << "      \"pid\": " << final_pid << "000,\n" 
            << "      \"tid\": " << final_tid << ",\n"
            << "      \"args\": " << args_str << "\n"
            << "    },\n";

        // 模拟时间线事件
        std::string sim_pid = final_pid;
        std::string sim_tid = final_tid;

        if (node.args.count("sim_pid")) sim_pid = node.args.at("sim_pid");
        else if (node.args.count("gpuid")) sim_pid = node.args.at("gpuid");

        if (node.args.count("sim_tid")) sim_tid = node.args.at("sim_tid");
        else if (node.args.count("tid")) sim_tid = node.args.at("tid");

        ofs << "    {\n"
            << "      \"name\": \"node_" << ActivityRecord::escape_json(rec->name) << "\",\n"
            << "      \"cat\": \"node_" << ActivityRecord::escape_json(rec->cat) << "\",\n"
            << "      \"ph\": \"X\",\n"
            << "      \"ts\": " << sim_time << ",\n"
            << "      \"dur\": " << dur << ",\n"
            << "      \"pid\": " << sim_pid << ",\n"
            << "      \"tid\": " << sim_tid << ",\n"
            << "      \"args\": " << args_str << "\n"
            << "    }";
    }

    for (const auto& edge : edges) {
        if (edge.src >= nodeid2recid.size() || edge.dst >= nodeid2recid.size()) continue;

        auto &rec1 = records[nodeid2recid[edge.src]];
        auto &rec2 = records[nodeid2recid[edge.dst]];

        std::string pid1 = "-1", tid1 = "-1", pid2 = "-1", tid2 = "-1";

        if (rec1->args.count("processId")) pid1 = rec1->args.at("processId");
        else if (rec1->args.count("deviceId")) pid1 = rec1->args.at("deviceId");
        else if (rec1->args.count("pid")) pid1 = rec1->args.at("pid");
        if (rec1->args.count("threadId")) tid1 = rec1->args.at("threadId");
        else if (rec1->args.count("streamId")) tid1 = rec1->args.at("streamId");
        else if (rec1->args.count("tid")) tid1 = rec1->args.at("tid");

        if (nodes[edge.src].args.count("sim_pid")) pid1 = nodes[edge.src].args.at("sim_pid");
        else if (nodes[edge.src].args.count("gpuid")) pid1 = nodes[edge.src].args.at("gpuid");
        if (nodes[edge.src].args.count("sim_tid")) tid1 = nodes[edge.src].args.at("sim_tid");
        else if (nodes[edge.src].args.count("tid")) tid1 = nodes[edge.src].args.at("tid");

        if (rec2->args.count("processId")) pid2 = rec2->args.at("processId");
        else if (rec2->args.count("deviceId")) pid2 = rec2->args.at("deviceId");
        else if (rec2->args.count("pid")) pid2 = rec2->args.at("pid");
        if (rec2->args.count("threadId")) tid2 = rec2->args.at("threadId");
        else if (rec2->args.count("streamId")) tid2 = rec2->args.at("streamId");
        else if (rec2->args.count("tid")) tid2 = rec2->args.at("tid");

        if (nodes[edge.dst].args.count("sim_pid")) pid2 = nodes[edge.dst].args.at("sim_pid");
        else if (nodes[edge.dst].args.count("gpuid")) pid2 = nodes[edge.dst].args.at("gpuid");
        if (nodes[edge.dst].args.count("sim_tid")) tid2 = nodes[edge.dst].args.at("sim_tid");
        else if (nodes[edge.dst].args.count("tid")) tid2 = nodes[edge.dst].args.at("tid");

        uint64_t time1 = real_min, time2 = real_min;
        if (nodes[edge.src].args.count("simulationtime")) time1 += std::stoull(nodes[edge.src].args.at("simulationtime"));
        if (nodes[edge.dst].args.count("simulationtime")) time2 += std::stoull(nodes[edge.dst].args.at("simulationtime"));
        
        std::stringstream ss;
        ss << "0x" << std::hex << edge.src << edge.dst;

        ofs << ",\n    {\n"
            << "      \"name\": \"edge\",\n"
            << "      \"cat\": \"edge\",\n"
            << "      \"ph\": \"s\",\n"
            << "      \"ts\": " << time1 << ",\n"
            << "      \"pid\": "<< pid1 <<",\n"
            << "      \"tid\": "<< tid1 << ",\n"
            << "      \"id\": \"" << ss.str() << "\",\n"
            << "      \"args\": {\"type\": \"" << int(edge.type) << "\"}\n"
            << "    },\n"
            << "    {\n"
            << "      \"name\": \"edge\",\n"
            << "      \"cat\": \"edge\",\n"
            << "      \"ph\": \"t\",\n"
            << "      \"ts\": " << time2 << ",\n"
            << "      \"pid\": "<< pid2 <<",\n"
            << "      \"tid\": "<< tid2 <<",\n"
            << "      \"id\": \"" << ss.str() << "\",\n"
            << "      \"args\": {\"type\": \"" << int(edge.type) << "\"}\n"
            << "    }";
    }
    ofs << "\n  ]\n}\n";
}

// ==========================================
// 4. 主函数入口
// ==========================================

int main(int argc, char** argv) {
    std::vector<std::string> input_traces;
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            input_traces.push_back(argv[i]);
        }
    } else {
        // input_traces.push_back("../merged_trace.json");
        input_traces.push_back("../newtrace.json");
        // input_traces.push_back("/home/luojiyu/markov/20260505_trace/21layers-24infer/merged_trace.json");
    }

    std::vector<DAGGraph> graphs;
    int gpu_id = 0;

    for (const auto& trace_file : input_traces) {
        std::cout << "Loading trace from: " << trace_file << " as GPU " << gpu_id << std::endl;
        std::vector<std::unique_ptr<ActivityRecord>> records;
        parse_trace_json(trace_file, records);
        
        if (records.empty()) {
            std::cerr << "No records parsed for " << trace_file << ". Skipping." << std::endl;
            continue;
        }

        std::string raw_output_file = "raw_parsed_" + std::to_string(gpu_id) + ".json";
        export_raw_trace(raw_output_file, records);
        std::cout << "Exported raw parsed trace to " << raw_output_file << " for verification." << std::endl;
        
        graphs.push_back(DAGGraph::from_records(std::move(records), gpu_id));
        gpu_id++;
    }

    if (graphs.empty()) {
        std::cerr << "No valid graphs built. Exiting." << std::endl;
        return 1;
    }

    std::cout << "Merging " << graphs.size() << " graphs..." << std::endl;
    DAGGraph merged_graph = DAGGraph::merge_graphs(graphs);

    // ==========================================
    // 在这里调用 opt_scale 进行时间缩放，例如：
    // merged_graph.opt_scale("MatMul", 0.5); 
    // ==========================================

    std::cout << "Running end-to-end simulation..." << std::endl;
    merged_graph.simulation();

    // // ORI: 18036
    // // 8470
    // merged_graph.opt_scale("CPUInfer::sync",1.0/2);
    // merged_graph.simulation();
    
    // // 5673
    // merged_graph.opt_scale("CPUInfer::sync",1.0/3);
    // merged_graph.simulation();

    // // 4340
    // merged_graph.opt_scale("CPUInfer::sync",1.0/4);
    // merged_graph.simulation();

    // // 3465
    // merged_graph.opt_scale("CPUInfer::sync",1.0/5);
    // merged_graph.simulation();


    merged_graph.opt_scale("AscendCL@aclrtMemcpyAsync",2.0);// * 6.236/5.598);
    merged_graph.simulation();
    merged_graph.opt_scale("AscendCL@aclrtMemcpyAsync",3.0);// * 4.595/5.598);
    merged_graph.simulation();
    merged_graph.opt_scale("AscendCL@aclrtMemcpyAsync",4.0);// * 7.437/5.598);
    merged_graph.simulation();
    merged_graph.opt_scale("AscendCL@aclrtMemcpyAsync",5.0);// * 6.120/5.598);
    merged_graph.simulation();


    std::string output_file = "output_graph.json";
    merged_graph.to_chrome_tracing_json(output_file, true);
    
    std::cout << "Graph built and simulated successfully. Exported to " << output_file << std::endl;
    
    return 0;
}