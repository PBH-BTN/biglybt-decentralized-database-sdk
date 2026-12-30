#include "biglybt/bencode.hpp"

#include <algorithm>
#include <charconv>
#include <limits>
#include <stdexcept>

namespace biglybt::bencode {

namespace {

void encode_into(const Value& v, std::string& out) {
    if (v.is_int()) {
        out.push_back('i');
        out.append(std::to_string(v.as_int()));
        out.push_back('e');
    } else if (v.is_bytes()) {
        const auto& b = v.as_bytes();
        out.append(std::to_string(b.size()));
        out.push_back(':');
        out.append(b);
    } else if (v.is_list()) {
        out.push_back('l');
        for (const auto& item : v.as_list()) {
            encode_into(item, out);
        }
        out.push_back('e');
    } else if (v.is_dict()) {
        out.push_back('d');
        // std::map orders keys lexicographically by unsigned/char comparison;
        // ensure exact unsigned byte order (canonical Bencode).
        const auto& d = v.as_dict();
        std::vector<const std::pair<const std::string, Value>*> items;
        items.reserve(d.size());
        for (const auto& kv : d) items.push_back(&kv);
        std::sort(items.begin(), items.end(), [](const auto* a, const auto* b) {
            const auto& ka = a->first;
            const auto& kb = b->first;
            size_t n = std::min(ka.size(), kb.size());
            for (size_t i = 0; i < n; ++i) {
                uint8_t ca = static_cast<uint8_t>(ka[i]);
                uint8_t cb = static_cast<uint8_t>(kb[i]);
                if (ca != cb) return ca < cb;
            }
            return ka.size() < kb.size();
        });
        for (const auto* kv : items) {
            out.append(std::to_string(kv->first.size()));
            out.push_back(':');
            out.append(kv->first);
            encode_into(kv->second, out);
        }
        out.push_back('e');
    }
}

Value decode_at(std::string_view input, size_t& pos) {
    if (pos >= input.size()) {
        throw std::runtime_error("bencode: unexpected end of input");
    }
    char c = input[pos];
    if (c == 'i') {
        ++pos;
        size_t end = input.find('e', pos);
        if (end == std::string_view::npos) {
            throw std::runtime_error("bencode: unterminated integer");
        }
        std::string_view num_sv = input.substr(pos, end - pos);
        if (num_sv.empty()) {
            throw std::runtime_error("bencode: empty integer");
        }
        Int val = 0;
        auto [ptr, ec] = std::from_chars(num_sv.data(), num_sv.data() + num_sv.size(), val);
        if (ec != std::errc{} || ptr != num_sv.data() + num_sv.size()) {
            throw std::runtime_error("bencode: invalid integer");
        }
        pos = end + 1;
        return Value(val);
    }
    if (c == 'l') {
        ++pos;
        List list;
        while (pos < input.size() && input[pos] != 'e') {
            list.push_back(decode_at(input, pos));
        }
        if (pos >= input.size() || input[pos] != 'e') {
            throw std::runtime_error("bencode: unterminated list");
        }
        ++pos;
        return Value(std::move(list));
    }
    if (c == 'd') {
        ++pos;
        Dict dict;
        while (pos < input.size() && input[pos] != 'e') {
            Value k = decode_at(input, pos);
            if (!k.is_bytes()) {
                throw std::runtime_error("bencode: dict key must be byte string");
            }
            Value v = decode_at(input, pos);
            dict.emplace(k.as_bytes(), std::move(v));
        }
        if (pos >= input.size() || input[pos] != 'e') {
            throw std::runtime_error("bencode: unterminated dict");
        }
        ++pos;
        return Value(std::move(dict));
    }
    if (c >= '0' && c <= '9') {
        size_t colon = input.find(':', pos);
        if (colon == std::string_view::npos) {
            throw std::runtime_error("bencode: missing colon in byte string");
        }
        std::string_view len_sv = input.substr(pos, colon - pos);
        size_t len = 0;
        auto [ptr, ec] = std::from_chars(len_sv.data(), len_sv.data() + len_sv.size(), len);
        if (ec != std::errc{} || ptr != len_sv.data() + len_sv.size()) {
            throw std::runtime_error("bencode: invalid string length");
        }
        pos = colon + 1;
        if (pos + len > input.size()) {
            throw std::runtime_error("bencode: truncated byte string");
        }
        Bytes s(input.substr(pos, len));
        pos += len;
        return Value(std::move(s));
    }
    throw std::runtime_error(std::string("bencode: unexpected token '") + c + "'");
}

} // namespace

std::string encode(const Value& v) {
    std::string out;
    out.reserve(64);
    encode_into(v, out);
    return out;
}

std::pair<Value, size_t> decode_prefix(std::string_view input) {
    size_t pos = 0;
    Value v = decode_at(input, pos);
    return {std::move(v), pos};
}

Value decode(std::string_view input, bool allow_trailing) {
    auto [v, pos] = decode_prefix(input);
    if (!allow_trailing && pos != input.size()) {
        throw std::runtime_error("bencode: trailing bytes after value");
    }
    return v;
}

} // namespace biglybt::bencode
