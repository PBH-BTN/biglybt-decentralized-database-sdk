#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace biglybt::bencode {

class Value;

using Int = int64_t;
using Bytes = std::string;
using List = std::vector<Value>;
using Dict = std::map<std::string, Value>;

class Value {
public:
    using Storage = std::variant<Int, Bytes, List, Dict>;

    Value() : data_(Bytes{}) {}
    Value(Int v) : data_(v) {}
    Value(int v) : data_(static_cast<Int>(v)) {}
    Value(Bytes v) : data_(std::move(v)) {}
    Value(const char* s) : data_(Bytes(s)) {}
    Value(std::string_view sv) : data_(Bytes(sv)) {}
    Value(List v) : data_(std::move(v)) {}
    Value(Dict v) : data_(std::move(v)) {}

    bool is_int() const { return std::holds_alternative<Int>(data_); }
    bool is_bytes() const { return std::holds_alternative<Bytes>(data_); }
    bool is_list() const { return std::holds_alternative<List>(data_); }
    bool is_dict() const { return std::holds_alternative<Dict>(data_); }

    Int as_int() const { return std::get<Int>(data_); }
    const Bytes& as_bytes() const { return std::get<Bytes>(data_); }
    const List& as_list() const { return std::get<List>(data_); }
    const Dict& as_dict() const { return std::get<Dict>(data_); }

    Bytes& as_bytes_mut() { return std::get<Bytes>(data_); }
    List& as_list_mut() { return std::get<List>(data_); }
    Dict& as_dict_mut() { return std::get<Dict>(data_); }

    bool has(const std::string& key) const {
        if (!is_dict()) return false;
        const auto& d = as_dict();
        return d.find(key) != d.end();
    }

    const Value* get(const std::string& key) const {
        if (!is_dict()) return nullptr;
        const auto& d = as_dict();
        auto it = d.find(key);
        return (it != d.end()) ? &it->second : nullptr;
    }

    std::optional<Int> get_int(const std::string& key) const {
        const auto* v = get(key);
        if (v && v->is_int()) return v->as_int();
        return std::nullopt;
    }

    std::optional<Bytes> get_bytes(const std::string& key) const {
        const auto* v = get(key);
        if (v && v->is_bytes()) return v->as_bytes();
        return std::nullopt;
    }

    const Value& operator[](const std::string& key) const {
        return as_dict().at(key);
    }

    Value& operator[](const std::string& key) {
        if (!is_dict()) data_ = Dict{};
        return std::get<Dict>(data_)[key];
    }

    bool operator==(const Value& other) const { return data_ == other.data_; }
    bool operator!=(const Value& other) const { return data_ != other.data_; }

private:
    Storage data_;
};

std::string encode(const Value& v);
Value decode(std::string_view input, bool allow_trailing = false);
std::pair<Value, size_t> decode_prefix(std::string_view input);

inline Value bytes_from_vec(const std::vector<uint8_t>& vec) {
    return Value(Bytes(reinterpret_cast<const char*>(vec.data()), vec.size()));
}

inline std::vector<uint8_t> vec_from_bytes(const Bytes& s) {
    return std::vector<uint8_t>(reinterpret_cast<const uint8_t*>(s.data()),
                                reinterpret_cast<const uint8_t*>(s.data()) + s.size());
}

} // namespace biglybt::bencode
