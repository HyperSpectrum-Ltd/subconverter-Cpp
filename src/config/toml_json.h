#ifndef TOML_JSON_H_INCLUDED
#define TOML_JSON_H_INCLUDED

#include <toml.hpp>
#include <string>

static std::string tomlToJson(const toml::value &v)
{
    if (v.is_boolean())
        return v.as_boolean() ? "true" : "false";
    if (v.is_integer())
        return std::to_string(v.as_integer());
    if (v.is_floating())
        return std::to_string(v.as_floating());
    if (v.is_string())
    {
        std::string s = v.as_string();
        std::string out = "\"";
        for (char c : s)
        {
            if (c == '"') out += "\\\"";
            else if (c == '\\') out += "\\\\";
            else if (c == '\n') out += "\\n";
            else if (c == '\r') out += "\\r";
            else if (c == '\t') out += "\\t";
            else out += c;
        }
        out += "\"";
        return out;
    }
    if (v.is_array())
    {
        std::string out = "[";
        bool first = true;
        for (const auto &e : v.as_array())
        {
            if (!first) out += ",";
            first = false;
            out += tomlToJson(e);
        }
        out += "]";
        return out;
    }
    if (v.is_table())
    {
        std::string out = "{";
        bool first = true;
        for (const auto &kv : v.as_table())
        {
            if (!first) out += ",";
            first = false;
            out += "\"" + kv.first + "\":" + tomlToJson(kv.second);
        }
        out += "}";
        return out;
    }
    return "null";
}

#endif // TOML_JSON_H_INCLUDED
