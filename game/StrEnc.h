#pragma once
#include <cstddef>
#include <cstdint>

//SplitMix64
template <std::size_t N, uint64_t CompileKey>
struct XorString {
    std::array<char, N> data{};

    constexpr XorString(const char(&str)[N]) {

        //N - 1 avoids null terminator encryption
        for (std::size_t i = 0; i < N - 1; ++i) {

            uint64_t z = CompileKey + (static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15);
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
            z = z ^ (z >> 31);
            data[i] = static_cast<char>(str[i] ^ (static_cast<uint8_t>(z) + static_cast<uint8_t>(i)));
        }       
    }

    std::string decrypt(uint64_t runtime_key) const {
        std::string out(N - 1, '\0');
        for (std::size_t i = 0; i < N - 1; ++i) {
            uint64_t z = runtime_key + (static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15);
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
            z = z ^ (z >> 31);
            out[i] = static_cast<char>(data[i] ^ (static_cast<uint8_t>(z) + static_cast<uint8_t>(i)));
        }
        return out;
    }
};






#define XOR_STR(s, compile_key, runtime_key) [&]() { \
    constexpr XorString<sizeof(s), compile_key> encrypted(s); \
    return encrypted.decrypt(runtime_key); \
}()

#define XOR_STR_SH(s) XOR_STR( \
    s, \
    static_cast<uint64_t>(userKeyCpl), \
    static_cast<uint64_t>(g_Payload.vm_section_key) \
)
