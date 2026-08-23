#include <iostream>
#include <vector>
#include <string>
#include <sstream>
#include <map>
#include <iomanip>
#include <stdexcept>
#include <cstdint>

// ============================================================================
// OPCODES DEFINITION
// ============================================================================
enum Opcode : uint8_t {
    OP_STOP        = 0x00,
    OP_PUSH        = 0x01, // PUSH <val>
    OP_POP         = 0x02,
    OP_ADD         = 0x03,
    OP_SUB         = 0x04,
    OP_MUL         = 0x05,
    OP_EQ          = 0x07,
    OP_LT          = 0x08,
    OP_GT          = 0x09,
    OP_SLOAD       = 0x10, // SLOAD (key) -> val
    OP_SSTORE      = 0x11, // SSTORE (key, val)
    OP_CALLDATALOAD= 0x12, // CALLDATALOAD (idx) -> param
    OP_CALLER      = 0x13, // CALLER -> caller_id
    OP_JUMP        = 0x20, // JUMP (dest)
    OP_JUMPI       = 0x21, // JUMPI (dest, cond)
    OP_JUMPDEST    = 0x22, // Destination marker
    OP_DUP         = 0x30, // DUP top element
    OP_SWAP        = 0x31, // SWAP top 2 elements
    OP_REVERT      = 0xFD
};

// Gas Costs per Operation
struct GasSchedule {
    static constexpr int STEP = 3;
    static constexpr int ARITHMETIC = 5;
    static constexpr int JUMP = 8;
    static constexpr int JUMPI = 10;
    static constexpr int SLOAD = 50;
    static constexpr int SSTORE = 200;
};

// ============================================================================
// STACK MACHINE AND STATE ENGINE
// ============================================================================
class ExecutionContext {
public:
    std::vector<int64_t> stack;
    std::map<int64_t, int64_t> storage;
    std::vector<int64_t> calldata;
    int64_t caller = 0;
    int gas_limit = 0;
    int gas_used = 0;
    size_t pc = 0;
    bool reverted = false;
    std::string error_message = "";

    void consume_gas(int amount) {
        gas_used += amount;
        if (gas_used > gas_limit) {
            reverted = true;
            throw std::runtime_error("OUT_OF_GAS");
        }
    }

    void push(int64_t val) { stack.push_back(val); }

    int64_t pop() {
        if (stack.empty()) {
            reverted = true;
            throw std::runtime_error("STACK_UNDERFLOW");
        }
        int64_t v = stack.back();
        stack.pop_back();
        return v;
    }
};

class SmartContractVM {
public:
    static ExecutionContext execute(const std::vector<uint8_t>& code,
                                    const std::map<int64_t, int64_t>& initial_storage,
                                    const std::vector<int64_t>& calldata,
                                    int64_t caller,
                                    int gas_limit)
    {
        ExecutionContext ctx;
        ctx.storage = initial_storage;
        ctx.calldata = calldata;
        ctx.caller = caller;
        ctx.gas_limit = gas_limit;

        std::map<int64_t, int64_t> rollback_storage = initial_storage;

        try {
            while (ctx.pc < code.size()) {
                ctx.consume_gas(GasSchedule::STEP);
                uint8_t op = code[ctx.pc++];

                switch (op) {
                    case OP_STOP:
                        return ctx;

                    case OP_PUSH: {
                        if (ctx.pc + 8 > code.size()) throw std::runtime_error("MALFORMED_BYTECODE");
                        int64_t val = 0;
                        for (int i = 0; i < 8; ++i) {
                            val = (val << 8) | code[ctx.pc++];
                        }
                        ctx.push(val);
                        break;
                    }

                    case OP_POP:
                        ctx.pop();
                        break;

                    case OP_ADD: {
                        ctx.consume_gas(GasSchedule::ARITHMETIC);
                        int64_t a = ctx.pop();
                        int64_t b = ctx.pop();
                        ctx.push(a + b);
                        break;
                    }

                    case OP_SUB: {
                        ctx.consume_gas(GasSchedule::ARITHMETIC);
                        int64_t a = ctx.pop();
                        int64_t b = ctx.pop();
                        if (a < b) throw std::runtime_error("ARITHMETIC_UNDERFLOW");
                        ctx.push(a - b);
                        break;
                    }

                    case OP_MUL: {
                        ctx.consume_gas(GasSchedule::ARITHMETIC);
                        int64_t a = ctx.pop();
                        int64_t b = ctx.pop();
                        ctx.push(a * b);
                        break;
                    }

                    case OP_EQ: {
                        int64_t a = ctx.pop();
                        int64_t b = ctx.pop();
                        ctx.push(a == b ? 1 : 0);
                        break;
                    }

                    case OP_LT: {
                        int64_t a = ctx.pop();
                        int64_t b = ctx.pop();
                        ctx.push(a < b ? 1 : 0);
                        break;
                    }

                    case OP_GT: {
                        int64_t a = ctx.pop();
                        int64_t b = ctx.pop();
                        ctx.push(a > b ? 1 : 0);
                        break;
                    }

                    case OP_SLOAD: {
                        ctx.consume_gas(GasSchedule::SLOAD);
                        int64_t key = ctx.pop();
                        int64_t val = ctx.storage.count(key) ? ctx.storage[key] : 0;
                        ctx.push(val);
                        break;
                    }

                    case OP_SSTORE: {
                        ctx.consume_gas(GasSchedule::SSTORE);
                        int64_t key = ctx.pop();
                        int64_t val = ctx.pop();
                        ctx.storage[key] = val;
                        break;
                    }

                    case OP_CALLDATALOAD: {
                        int64_t idx = ctx.pop();
                        if (idx < 0 || idx >= static_cast<int64_t>(ctx.calldata.size())) {
                            ctx.push(0);
                        } else {
                            ctx.push(ctx.calldata[idx]);
                        }
                        break;
                    }

                    case OP_CALLER:
                        ctx.push(ctx.caller);
                        break;

                    case OP_JUMP: {
                        ctx.consume_gas(GasSchedule::JUMP);
                        int64_t dest = ctx.pop();
                        if (dest < 0 || dest >= static_cast<int64_t>(code.size()) || code[dest] != OP_JUMPDEST) {
                            throw std::runtime_error("INVALID_JUMP_DESTINATION");
                        }
                        ctx.pc = dest;
                        break;
                    }

                    case OP_JUMPI: {
                        ctx.consume_gas(GasSchedule::JUMPI);
                        int64_t dest = ctx.pop();
                        int64_t cond = ctx.pop();
                        if (cond != 0) {
                            if (dest < 0 || dest >= static_cast<int64_t>(code.size()) || code[dest] != OP_JUMPDEST) {
                                throw std::runtime_error("INVALID_JUMP_DESTINATION");
                            }
                            ctx.pc = dest;
                        }
                        break;
                    }

                    case OP_JUMPDEST:
                        break;

                    case OP_DUP: {
                        if (ctx.stack.empty()) throw std::runtime_error("STACK_UNDERFLOW");
                        ctx.push(ctx.stack.back());
                        break;
                    }

                    case OP_SWAP: {
                        if (ctx.stack.size() < 2) throw std::runtime_error("STACK_UNDERFLOW");
                        std::swap(ctx.stack[ctx.stack.size() - 1], ctx.stack[ctx.stack.size() - 2]);
                        break;
                    }

                    case OP_REVERT:
                        throw std::runtime_error("EXECUTION_REVERTED");

                    default:
                        throw std::runtime_error("UNKNOWN_OPCODE");
                }
            }
        } catch (const std::exception& ex) {
            ctx.reverted = true;
            ctx.error_message = ex.what();
            ctx.storage = rollback_storage; // Rollback state changes on failure
        }
        return ctx;
    }
};

// ============================================================================
// INTERFACE: JSON-COMPATIBLE CLI RUNNER
// ============================================================================
static std::vector<uint8_t> parse_hex(const std::string& hex) {
    std::vector<uint8_t> bytes;
    for (size_t i = 0; i < hex.length(); i += 2) {
        bytes.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    }
    return bytes;
}

int main(int argc, char* argv[]) {
    // Mode 1: Self-Test Demo
    if (argc < 2) {
        std::cout << "--- Smart Contract VM Engine Initialized (C++17) ---\n";
        std::cout << "Usage for IPC/CLI: ./smart_contract_vm <HEX_BYTECODE> <CALLER> <GAS_LIMIT> [CALLDATA_CSV] [STORAGE_KEY=VAL_CSV]\n";
        return 0;
    }

    std::string bytecode_hex = argv[1];
    int64_t caller = std::stoll(argv[2]);
    int gas_limit = std::stoi(argv[3]);

    std::vector<int64_t> calldata;
    if (argc > 4 && std::string(argv[4]) != "-") {
        std::stringstream ss(argv[4]);
        std::string item;
        while (std::getline(ss, item, ',')) {
            if (!item.empty()) calldata.push_back(std::stoll(item));
        }
    }

    std::map<int64_t, int64_t> storage;
    if (argc > 5 && std::string(argv[5]) != "-") {
        std::stringstream ss(argv[5]);
        std::string pair;
        while (std::getline(ss, pair, ',')) {
            size_t eq = pair.find('=');
            if (eq != std::string::npos) {
                storage[std::stoll(pair.substr(0, eq))] = std::stoll(pair.substr(eq + 1));
            }
        }
    }

    std::vector<uint8_t> code = parse_hex(bytecode_hex);
    ExecutionContext ctx = SmartContractVM::execute(code, storage, calldata, caller, gas_limit);

    // Output JSON Receipt to stdout for Python Interop
    std::cout << "{\n";
    std::cout << "  \"status\": \"" << (ctx.reverted ? "REVERT" : "SUCCESS") << "\",\n";
    std::cout << "  \"error\": \"" << ctx.error_message << "\",\n";
    std::cout << "  \"gas_used\": " << ctx.gas_used << ",\n";
    std::cout << "  \"storage\": {";
    bool first = true;
    for (const auto& [k, v] : ctx.storage) {
        if (!first) std::cout << ", ";
        std::cout << "\"" << k << "\": " << v;
        first = false;
    }
    std::cout << "}\n";
    std::cout << "}\n";

    return 0;
}