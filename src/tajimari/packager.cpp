#include "tajimari/packager.hpp"

#include <algorithm>
#include <filesystem>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include "tajimari/base.hpp"
#include "tajimari/injector.hpp"
#include "tajimari/license.hpp"
#include "tajimari/platform.hpp"
#include "tajimari/symbols.hpp"

namespace tajimari::packager {

namespace {

std::filesystem::path utf8_path(std::string_view s) {
    return std::filesystem::path(std::u8string_view(
        reinterpret_cast<const char8_t*>(s.data()), s.size()));
}

std::string path_to_utf8(const std::filesystem::path& p) {
    const std::u8string u8 = p.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

void report_progress(const ProgressCallback& cb, int percent,
                     const std::string& stage) {
    if (cb) {
        cb(percent, stage);
    }
}

std::optional<uint64_t> try_parse_hex_addr(const std::string& token) {
    if (token.size() < 3 || token[0] != '0' ||
        (token[1] != 'x' && token[1] != 'X')) {
        return std::nullopt;
    }
    try {
        size_t consumed = 0;
        const uint64_t val = std::stoull(token, &consumed, 16);
        if (consumed == token.size()) return val;
    } catch (...) {
    }
    return std::nullopt;
}

std::string strip_leading_underscore(const std::string& s) {
    return (!s.empty() && s[0] == '_') ? s.substr(1) : s;
}

std::vector<targetvm::FunctionRule> resolve_function_rules(
    std::span<const uint8_t> target, const binary::BinaryInfo& info,
    const PackRequest& request) {
    const bool has_any = !request.function_rules.empty() ||
                         !request.selected_function_addresses.empty() ||
                         !request.selected_function_names.empty() ||
                         !request.mutate_function_names.empty() ||
                         !request.ultra_function_names.empty() ||
                         !request.lock_function_names.empty();
    if (!has_any) {
        return {};
    }
    const std::vector<targetvm::FunctionInfo> discovered =
        targetvm::discover_functions(target, info);

    std::unordered_map<uint64_t, targetvm::FunctionRule> rules_by_addr;
    auto upsert = [&](uint64_t addr, targetvm::ProtectionMode mode,
                      bool set_lock) {
        auto it = rules_by_addr.find(addr);
        if (it == rules_by_addr.end()) {
            rules_by_addr.emplace(
                addr, targetvm::FunctionRule{addr, mode, set_lock});
        } else {
            if (mode != targetvm::ProtectionMode::Native) {
                it->second.mode = mode;
            }
            if (set_lock) {
                it->second.lock_to_key = true;
            }
        }
    };

    auto name_matches = [](const std::string& fn_name, const std::string& spec) -> bool {
        const std::string unprefixed = strip_leading_underscore(fn_name);
        if (fn_name == spec || unprefixed == spec ||
            strip_leading_underscore(spec) == unprefixed) {
            return true;
        }
        const std::string demangled = targetvm::demangle_symbol(fn_name);
        if (demangled == spec) return true;
        const size_t lparen = demangled.find('(');
        if (lparen != std::string::npos && demangled.substr(0, lparen) == spec) {
            return true;
        }
        return false;
    };

    auto apply_name_matches = [&](const std::string& spec, auto&& apply_fn) -> bool {
        std::vector<const targetvm::FunctionInfo*> matches;
        for (const targetvm::FunctionInfo& fn : discovered) {
            if (name_matches(fn.name, spec)) {
                matches.push_back(&fn);
            }
        }
        if (matches.empty()) {
            for (const binary::FunctionSymbol& sym : info.functions) {
                if (name_matches(sym.name, spec)) {
                    for (const targetvm::FunctionInfo& fn : discovered) {
                        if (fn.address == sym.address) {
                            matches.push_back(&fn);
                        }
                    }
                }
            }
        }
        if (matches.empty()) {
            return false;
        }
        // If a symbol resolves to both a tiny ILT/jump thunk (<= 5 B) and a
        // full function body, prefer the real function body(s).
        bool has_non_thunk = false;
        for (const targetvm::FunctionInfo* fn : matches) {
            if (fn->size > 5U) {
                has_non_thunk = true;
                break;
            }
        }
        for (const targetvm::FunctionInfo* fn : matches) {
            if (has_non_thunk && fn->size <= 5U) {
                continue;
            }
            apply_fn(fn->address);
        }
        return true;
    };

    auto resolve_spec = [&](const std::string& spec,
                            targetvm::ProtectionMode mode, bool lock_flag) {
        bool matched = false;
        if (const auto hex_val = try_parse_hex_addr(spec); hex_val.has_value()) {
            for (const targetvm::FunctionInfo& fn : discovered) {
                if (fn.address == *hex_val || fn.image_offset == *hex_val) {
                    upsert(fn.address, mode, lock_flag);
                    matched = true;
                }
            }
        }
        if (!matched) {
            matched = apply_name_matches(
                spec, [&](uint64_t addr) { upsert(addr, mode, lock_flag); });
        }
        if (!matched) {
            throw Error("function not found in target: " + spec);
        }
    };

    for (const targetvm::FunctionRule& rule : request.function_rules) {
        if (rule.mode != targetvm::ProtectionMode::Native || rule.lock_to_key) {
            rules_by_addr[rule.address] = rule;
        }
    }
    for (uint64_t addr : request.selected_function_addresses) {
        upsert(addr, targetvm::ProtectionMode::Virtualization, false);
    }
    for (const std::string& spec : request.selected_function_names) {
        resolve_spec(spec, targetvm::ProtectionMode::Virtualization, false);
    }
    for (const std::string& spec : request.mutate_function_names) {
        resolve_spec(spec, targetvm::ProtectionMode::Mutation, false);
    }
    for (const std::string& spec : request.ultra_function_names) {
        resolve_spec(spec, targetvm::ProtectionMode::Ultra, false);
    }
    for (const std::string& spec : request.lock_function_names) {
        // Default to Virtualization if not already specified as Ultra.
        bool matched = false;
        auto mark_locked = [&](uint64_t addr) {
            auto it = rules_by_addr.find(addr);
            if (it == rules_by_addr.end()) {
                rules_by_addr.emplace(
                    addr, targetvm::FunctionRule{
                              addr, targetvm::ProtectionMode::Virtualization, true});
            } else {
                it->second.lock_to_key = true;
            }
            matched = true;
        };
        if (const auto hex_val = try_parse_hex_addr(spec); hex_val.has_value()) {
            for (const targetvm::FunctionInfo& fn : discovered) {
                if (fn.address == *hex_val || fn.image_offset == *hex_val) {
                    mark_locked(fn.address);
                }
            }
        }
        if (!matched) {
            matched = apply_name_matches(spec, mark_locked);
        }
        if (!matched) {
            throw Error("function not found in target: " + spec);
        }
    }

    std::vector<targetvm::FunctionRule> out;
    out.reserve(rules_by_addr.size());
    for (auto& [addr, rule] : rules_by_addr) {
        out.push_back(rule);
    }
    std::sort(out.begin(), out.end(),
              [](const targetvm::FunctionRule& a,
                 const targetvm::FunctionRule& b) {
                  return a.address < b.address;
              });
    return out;
}

}  // namespace

std::string default_pack_output(const std::string& input_path) {
    const std::filesystem::path path = utf8_path(input_path);
    const std::string filename =
        path_to_utf8(path.stem()) + "_protected" + path_to_utf8(path.extension());
    return path.parent_path().empty()
        ? filename
        : path_to_utf8(path.parent_path() / utf8_path(filename));
}

std::string find_default_stub(const std::string& reference_executable) {
    if (reference_executable.empty()) {
        return {};
    }
    std::error_code ec;
    const std::filesystem::path input_ref = utf8_path(reference_executable);
    std::filesystem::path ref_path =
        std::filesystem::weakly_canonical(input_ref, ec);
    if (ec || ref_path.empty()) {
        ref_path = input_ref;
    }
    const std::filesystem::path dir = ref_path.parent_path();
    if (dir.empty()) {
        return {};
    }
#ifdef _WIN32
    const char* stub_name = "tajimari_stub.exe";
#else
    const char* stub_name = "tajimari_stub";
#endif
    const std::filesystem::path candidate = dir / stub_name;
    ec.clear();
    if (std::filesystem::is_regular_file(candidate, ec) && !ec) {
        return path_to_utf8(candidate);
    }
    return {};
}

std::vector<std::string> flags_list(uint16_t flags) {
    static constexpr std::pair<uint16_t, const char*> kFlagNames[] = {
        {pack::FLAG_COMPRESSED, "compressed"},
        {pack::FLAG_ANTI_DEBUG, "anti-debug"},
        {pack::FLAG_ANTI_VM, "anti-vm"},
        {pack::FLAG_MEMORY_PROTECTED, "memory-protected"},
        {pack::FLAG_IMPORT_PROTECTED, "import-protected"},
        {pack::FLAG_LICENSING, "licensing"},
        {pack::FLAG_VIRTUAL_FILES, "virtual-files"},
        {pack::FLAG_STRING_PROTECTED, "string-protected"},
        {pack::FLAG_RESOURCE_PROTECTED, "resource-protected"},
        {pack::FLAG_VM, "virtualized-guard"},
        {pack::FLAG_TARGET_VM, "target-virtualization"},
        {pack::FLAG_SCRUBBED, "code-scrubbed"},
    };
    std::vector<std::string> result;
    for (const auto& [bit, name] : kFlagNames) {
        if ((flags & bit) != 0) {
            result.emplace_back(name);
        }
    }
    return result;
}

std::string flags_text(uint16_t flags) {
    const std::vector<std::string> items = flags_list(flags);
    if (items.empty()) {
        return "none";
    }
    std::string result;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) result += ", ";
        result += items[i];
    }
    return result;
}

PackResult pack_executable(const PackRequest& request,
                           std::span<const uint8_t> fallback_shell,
                           const ProgressCallback& progress) {
    if (request.input_path.empty()) {
        throw Error("pack requires an input executable");
    }

    const std::string output_path = request.output_path.empty()
        ? default_pack_output(request.input_path)
        : request.output_path;

    report_progress(progress, 5, "Reading target executable...");
    const std::vector<uint8_t> target = platform::read_file(request.input_path);

    report_progress(progress, 12, "Parsing target binary metadata...");
    binary::BinaryInfo info = binary::parse_binary(target);
    if (!info.is_executable && !request.in_place) {
        throw Error("input image is not an executable: " + request.input_path);
    }

    // Load explicit or auto-discovered external debug symbols (.dSYM / .pdb / .map).
    {
        const std::string sym_path =
            !request.symbols_path.empty()
                ? request.symbols_path
                : symbols::auto_discover_symbols(request.input_path);
        if (!sym_path.empty()) {
            const auto ext_syms = symbols::load_external_symbols(sym_path, info);
            symbols::merge_external_symbols(info, ext_syms);
        }
    }

    PackResult result;

    // In-place binary section injection mode (--in-place): mutates selected
    // functions (or all hookable functions when none specified) directly into a
    // new RX section inside the target executable or shared library (.dylib /
    // .so / .dll) with ZERO runtime shell and ZERO temp files.
    if (request.in_place) {
        report_progress(progress, 30, "Mutating functions for in-place section injection...");
        const uint64_t seed =
            request.seed.has_value() ? (*request.seed == 0 ? 1ULL : *request.seed) : random_u64();
        std::vector<targetvm::FunctionRule> rules =
            resolve_function_rules(target, info, request);
        const auto all_fns = targetvm::discover_functions(target, info);
        auto is_sdk_section = [](const std::string& sec) {
            return sec == ".tjsdk" || sec == "__tjsdk";
        };
        const uint64_t min_patch_size =
            info.architecture == binary::Architecture::X86_64 ? 5ULL : 4ULL;
        if (rules.empty()) {
            auto is_crt_helper = [&](const targetvm::FunctionInfo& fn) -> bool {
                const std::string& name = fn.name;
                if (name == "_start" || name == "deregister_tm_clones" ||
                    name == "register_tm_clones" ||
                    name == "__do_global_dtors_aux" ||
                    name == "frame_dummy" || name == "_init" ||
                    name == "_fini") {
                    return true;
                }
                if (info.format == binary::Format::PE) {
                    if (info.entry_point != 0 && fn.address == info.entry_point) {
                        return true;
                    }
                    auto starts_with = [&](std::string_view prefix) {
                        return name.size() >= prefix.size() &&
                               name.compare(0, prefix.size(), prefix) == 0;
                    };
                    if (name == "mainCRTStartup" ||
                        name == "wmainCRTStartup" ||
                        name == "WinMainCRTStartup" ||
                        name == "wWinMainCRTStartup" ||
                        name == "_DllMainCRTStartup" ||
                        name == "DllMainCRTStartup" ||
                        name == "_CRT_INIT" ||
                        name == "dllmain_dispatch" ||
                        name == "dllmain_crt_dispatch" ||
                        name == "dllmain_crt_process_attach" ||
                        name == "dllmain_crt_process_detach" ||
                        name == "dllmain_raw" ||
                        name == "pre_c_initialization" ||
                        name == "post_pgo_initialization" ||
                        name == "pre_cpp_initialization" ||
                        name == "__chkstk" ||
                        name == "__C_specific_handler" ||
                        name == "atexit" ||
                        name == "_atexit" ||
                        name == "_onexit" ||
                        name == "at_quick_exit" ||
                        name == "__crt_debugger_hook" ||
                        name == "__get_entropy" ||
                        name == "__processor_features_init" ||
                        name == "_get_startup_argv_mode" ||
                        name == "NtCurrentTeb" ||
                        name == "find_pe_section" ||
                        name == "is_potentially_valid_image_base" ||
                        name == "ReadNoFence64" ||
                        name == "ReadPointerNoFence" ||
                        starts_with("__scrt_") ||
                        starts_with("_scrt_") ||
                        starts_with("__security_") ||
                        starts_with("__report_") ||
                        starts_with("__isa_available") ||
                        starts_with("_guard_") ||
                        starts_with("_alloca_probe") ||
                        starts_with("__GSHandlerCheck") ||
                        starts_with("__CxxFrameHandler") ||
                        starts_with("__castguard_") ||
                        starts_with("_RTC_") ||
                        starts_with("__acrt_") ||
                        starts_with("__vcrt_") ||
                        starts_with("__local_stdio_") ||
                        starts_with("__DecodeWodOpcode") ||
                        starts_with("__GetV3FrameOffset") ||
                        starts_with("__GetWodSize") ||
                        name.find("_GsFailureOnError") != std::string::npos ||
                        name.find("__GSGetFrameOffset") != std::string::npos ||
                        name.find("__GSGetV3FrameOffset") != std::string::npos ||
                        name.find("$dtor$") != std::string::npos ||
                        name.find("$catch$") != std::string::npos ||
                        name.find("$filt$") != std::string::npos ||
                        name.find("$fin$") != std::string::npos ||
                        name.find("::filt$") != std::string::npos ||
                        name.find("::fin$") != std::string::npos) {
                        return true;
                    }
                }
                return false;
            };
            for (const targetvm::FunctionInfo& fn : all_fns) {
                if (fn.size >= 8 && fn.size >= min_patch_size &&
                    !fn.is_initializer && !is_sdk_section(fn.section) &&
                    !is_crt_helper(fn)) {
                    rules.push_back(targetvm::FunctionRule{
                        fn.address, targetvm::ProtectionMode::Mutation, false});
                }
            }
        }
        if (rules.empty()) {
            throw Error("no functions found for in-place mutation");
        }
        std::unordered_map<uint64_t, const targetvm::FunctionInfo*> by_addr;
        for (const auto& fn : all_fns) by_addr.emplace(fn.address, &fn);

        const bool explicit_rules =
            !request.mutate_function_names.empty() || !request.function_rules.empty();
        std::vector<mutator::MutatedFunction> mutated;
        for (const targetvm::FunctionRule& rule : rules) {
            if (rule.mode != targetvm::ProtectionMode::Mutation) {
                throw Error("--in-place currently supports native Mutation mode only");
            }
            auto it = by_addr.find(rule.address);
            if (it == by_addr.end()) continue;
            const targetvm::FunctionInfo& fn = *it->second;
            if (is_sdk_section(fn.section)) {
                if (explicit_rules) {
                    throw Error("cannot mutate SDK function in " + fn.section + ": " + fn.name);
                }
                continue;
            }
            if (fn.size < min_patch_size) {
                if (explicit_rules) {
                    throw Error("function " + fn.name + " (" + std::to_string(fn.size) +
                                " B) is too small for in-place patch");
                }
                continue;
            }
            try {
                uint64_t s = seed ^ (fn.address * 0x9E3779B97F4A7C15ULL);
                mutated.push_back(mutator::mutate_native_function(
                    target, info, fn.address, fn.size, splitmix64(s) | 1ULL));
            } catch (const Error& err) {
                if (explicit_rules) {
                    throw;
                }
                result.warnings.push_back(
                    "Skipped in-place mutation of " + fn.name + ": " + err.what());
            }
        }
        if (!explicit_rules && !mutated.empty()) {
            // Collect external branch targets across all discovered functions so
            // auto in-place mode never scrubs a function whose interior is
            // jumped into from outside (e.g. GCC hot/.cold split partitions).
            std::vector<uint64_t> ext_targets;
            for (const targetvm::FunctionInfo& fn : all_fns) {
                auto fn_targets = mutator::collect_external_branch_targets(
                    target, info, fn.address, fn.size);
                ext_targets.insert(ext_targets.end(),
                                   fn_targets.begin(), fn_targets.end());
            }
            for (const mutator::MutatedFunction& mf : mutated) {
                for (const mutator::MutatedReloc& r : mf.relocs) {
                    if (r.kind == mutator::RelocKind::Abs64) {
                        ext_targets.push_back(info.image_base + r.target_image_offset);
                    }
                }
            }
            std::sort(ext_targets.begin(), ext_targets.end());
            ext_targets.erase(std::unique(ext_targets.begin(), ext_targets.end()),
                              ext_targets.end());

            // Also detect overlapping mutated spans so scrubbing one function
            // never clobbers another mutated function's entry trampoline.
            struct SpanIdx {
                uint64_t begin = 0;
                uint64_t end = 0;
                size_t idx = 0;
            };
            std::vector<SpanIdx> spans;
            spans.reserve(mutated.size());
            for (size_t i = 0; i < mutated.size(); ++i) {
                const uint64_t b = info.image_base + mutated[i].image_offset;
                spans.push_back({b, b + mutated[i].original_size, i});
            }
            std::sort(spans.begin(), spans.end(),
                      [](const SpanIdx& a, const SpanIdx& b) {
                          return a.begin < b.begin ||
                                 (a.begin == b.begin && a.end < b.end);
                      });
            std::vector<bool> drop(mutated.size(), false);
            size_t max_idx = 0;
            uint64_t max_end = 0;
            for (size_t i = 0; i < spans.size(); ++i) {
                if (i > 0 && max_end > spans[i].begin) {
                    drop[max_idx] = true;
                    drop[spans[i].idx] = true;
                }
                if (i == 0 || spans[i].end > max_end) {
                    max_end = spans[i].end;
                    max_idx = spans[i].idx;
                }
            }

            std::vector<mutator::MutatedFunction> safe_mutated;
            safe_mutated.reserve(mutated.size());
            for (size_t i = 0; i < mutated.size(); ++i) {
                const uint64_t orig_va = info.image_base + mutated[i].image_offset;
                const uint64_t orig_end = orig_va + mutated[i].original_size;
                if (drop[i]) {
                    result.warnings.push_back(
                        "Skipped overlapping in-place mutation at 0x" + hex_u64(orig_va));
                    continue;
                }
                auto tit = std::upper_bound(ext_targets.begin(), ext_targets.end(), orig_va);
                if (tit != ext_targets.end() && *tit < orig_end) {
                    result.warnings.push_back(
                        "Skipped in-place mutation at 0x" + hex_u64(orig_va) +
                        ": external branch targets function interior at 0x" +
                        hex_u64(*tit));
                    continue;
                }
                safe_mutated.push_back(std::move(mutated[i]));
            }
            mutated = std::move(safe_mutated);
        }
        if (mutated.empty()) {
            throw Error("no target functions could be mutated in-place");
        }
        report_progress(progress, 68, "Injecting executable section in-place...");
        injector::InPlaceResult injected = injector::inject_mutated_functions(
            target, info, mutated, seed, request.watermark);

        report_progress(progress, 90, "Writing and signing in-place protected binary...");
        platform::write_file(output_path, injected.image);
        if (info.is_executable) {
            platform::make_executable(output_path);
        }
#if defined(__APPLE__)
        if (info.format == binary::Format::MachO) {
            std::string target_id =
                path_to_utf8(utf8_path(request.input_path).stem());
            if (target_id.empty()) target_id = "app";
            platform::ad_hoc_sign(output_path, target_id);
        }
#endif
        const auto final_bytes = platform::read_file(output_path);
        result.input_path = request.input_path;
        result.output_path = output_path;
        result.target_info = info;
        result.original_size = target.size();
        result.output_file_size = final_bytes.size();
        result.mutated_functions = injected.mutated_functions_count;
        result.in_place = true;
        result.injected_section_va = injected.injected_va;
        result.injected_code_bytes = injected.injected_code_bytes;
        report_progress(progress, 100, "Done");
        return result;
    }

    report_progress(progress, 18, "Loading native shell image...");
    std::vector<uint8_t> shell_bytes;
    if (!request.shell_path.empty()) {
        shell_bytes = platform::read_file(request.shell_path);
    } else if (!fallback_shell.empty()) {
        shell_bytes.assign(fallback_shell.begin(), fallback_shell.end());
    } else {
        throw Error("shell executable image is required");
    }

#if defined(__APPLE__)
    // On macOS, re-sign the Mach-O shell copy with the target binary's name as
    // its ad-hoc signing identifier before hashing/packing so the protected
    // executable does not expose `Identifier=tajimari_stub`.
    if (shell_bytes.size() >= 4) {
        const uint32_t m = read_u32(shell_bytes, 0, "shell magic");
        const bool is_macho = m == 0xFEEDFACFU || m == 0xFEEDFACEU ||
                              m == 0xBEBAFECAU || m == 0xCAFEBABEU;
        if (is_macho) {
            std::string target_id =
                path_to_utf8(utf8_path(request.input_path).stem());
            if (target_id.empty()) {
                target_id = "app";
            }
            const std::string tmp_dir = platform::make_temp_directory();
            const std::string tmp_shell = tmp_dir + "/shell";
            try {
                platform::write_file(tmp_shell, shell_bytes);
                platform::ad_hoc_sign(tmp_shell, target_id);
                shell_bytes = platform::read_file(tmp_shell);
            } catch (...) {
                // Keep original shell bytes if codesign is unavailable.
            }
            std::error_code ec;
            std::filesystem::remove_all(utf8_path(tmp_dir), ec);
        }
    }
#endif

    // On PE shells (Windows), scrub the PE Export Directory module name
    // (which MSVC linker fills with "tajimari_stub.exe") and any CodeView RSDS
    // PDB path string so protected executables carry zero tool brand strings.
    if (shell_bytes.size() >= 0x100 && shell_bytes[0] == 'M' && shell_bytes[1] == 'Z') {
        const uint32_t nt = read_u32(shell_bytes, 0x3C, "PE e_lfanew");
        if (nt + 0x100 <= shell_bytes.size() &&
            read_u32(shell_bytes, nt, "PE sig") == 0x00004550U) {
            const uint16_t nsec = read_u16(shell_bytes, nt + 6, "PE nsec");
            const uint16_t opt_sz = read_u16(shell_bytes, nt + 20, "PE opt sz");
            const size_t opt = static_cast<size_t>(nt) + 24U;
            const size_t sec_tbl = opt + opt_sz;
            if (opt + 2 <= shell_bytes.size() &&
                sec_tbl + static_cast<size_t>(nsec) * 40U <= shell_bytes.size()) {
                const uint16_t magic = read_u16(shell_bytes, opt, "PE magic");
                const size_t dd_off = (magic == 0x20BU) ? (opt + 112U) : (opt + 96U);
                const size_t dd_cnt_off = (magic == 0x20BU) ? (opt + 108U) : (opt + 92U);
                auto rva_to_off = [&](uint32_t rva) -> std::optional<size_t> {
                    for (uint16_t i = 0; i < nsec; ++i) {
                        const size_t sh = sec_tbl + static_cast<size_t>(i) * 40U;
                        const uint32_t vsz = read_u32(shell_bytes, sh + 8, "vsz");
                        const uint32_t va = read_u32(shell_bytes, sh + 12, "va");
                        const uint32_t rsz = read_u32(shell_bytes, sh + 16, "rsz");
                        const uint32_t roff = read_u32(shell_bytes, sh + 20, "roff");
                        const uint32_t span = std::max(vsz, rsz);
                        if (rva >= va && rva < va + span) {
                            const size_t off = static_cast<size_t>(roff) + (rva - va);
                            if (off < shell_bytes.size()) return off;
                        }
                    }
                    return std::nullopt;
                };
                if (dd_cnt_off + 4 <= shell_bytes.size()) {
                    const uint32_t dd_cnt = read_u32(shell_bytes, dd_cnt_off, "dd count");
                    // DataDirectory[0] = Export Directory: scrub module Name if it leaks brand.
                    if (dd_cnt > 0 && dd_off + 8 <= shell_bytes.size()) {
                        const uint32_t exp_rva = read_u32(shell_bytes, dd_off, "exp rva");
                        const uint32_t exp_sz = read_u32(shell_bytes, dd_off + 4, "exp sz");
                        if (exp_rva != 0 && exp_sz >= 40) {
                            if (auto exp_off = rva_to_off(exp_rva);
                                exp_off.has_value() && *exp_off + 40 <= shell_bytes.size()) {
                                const uint32_t name_rva =
                                    read_u32(shell_bytes, *exp_off + 12, "exp name rva");
                                if (auto name_off = rva_to_off(name_rva); name_off.has_value()) {
                                    size_t len = 0;
                                    while (*name_off + len < shell_bytes.size() &&
                                           shell_bytes[*name_off + len] != 0 && len < 260) {
                                        ++len;
                                    }
                                    std::string lower(len, '\0');
                                    for (size_t k = 0; k < len; ++k) {
                                        unsigned char c = shell_bytes[*name_off + k];
                                        lower[k] = (c >= 'A' && c <= 'Z')
                                                       ? static_cast<char>(c - 'A' + 'a')
                                                       : static_cast<char>(c);
                                    }
                                    if (lower.find("tajimari") != std::string::npos) {
                                        const char* repl = "app.exe";
                                        const size_t rlen = std::min<size_t>(len, 7);
                                        std::memset(shell_bytes.data() + *name_off, 0, len);
                                        std::memcpy(shell_bytes.data() + *name_off, repl, rlen);
                                    }
                                }
                            }
                        }
                    }
                    // DataDirectory[6] = Debug Directory: zero any RSDS PDB path string.
                    if (dd_cnt > 6 && dd_off + 6 * 8 + 8 <= shell_bytes.size()) {
                        const uint32_t dbg_rva = read_u32(shell_bytes, dd_off + 48, "dbg rva");
                        const uint32_t dbg_sz = read_u32(shell_bytes, dd_off + 52, "dbg sz");
                        if (dbg_rva != 0 && dbg_sz >= 28) {
                            if (auto dbg_off = rva_to_off(dbg_rva); dbg_off.has_value()) {
                                for (size_t pos = 0;
                                     pos + 28 <= dbg_sz && *dbg_off + pos + 28 <= shell_bytes.size();
                                     pos += 28) {
                                    const uint32_t type = read_u32(shell_bytes, *dbg_off + pos + 12, "dbg type");
                                    const uint32_t sz = read_u32(shell_bytes, *dbg_off + pos + 16, "dbg raw sz");
                                    const uint32_t ptr = read_u32(shell_bytes, *dbg_off + pos + 24, "dbg raw ptr");
                                    if (type == 2U && sz > 24 &&
                                        static_cast<size_t>(ptr) + sz <= shell_bytes.size() &&
                                        std::memcmp(shell_bytes.data() + ptr, "RSDS", 4) == 0) {
                                        std::memset(shell_bytes.data() + ptr + 24, 0, sz - 24);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    runtime::Config runtime_config;
    runtime_config.build_date = license::current_date();
    if (request.license_secret.has_value()) {
        runtime_config.license_secret = *request.license_secret;
        runtime_config.has_license_secret = true;
    }
    if (request.license_public_key.has_value()) {
        runtime_config.license_public_key = *request.license_public_key;
        runtime_config.has_license_public_key = true;
    }
    runtime_config.revoked_serial_hashes = request.revoked_serial_hashes;
    runtime_config.watermark = request.watermark;
    runtime_config.memory_crc_enabled = request.memory_protection;

    report_progress(progress, 24, "Loading virtual files...");
    for (const auto& [name, path] : request.virtual_files) {
        for (const runtime::VirtualFile& existing : runtime_config.virtual_files) {
            if (existing.name == name) {
                throw Error("duplicate virtual file name: " + name);
            }
        }
        runtime_config.virtual_files.push_back(
            runtime::VirtualFile{name, platform::read_file(path)});
    }

    pack::PackOptions options;
    options.compress = request.compress;
    options.virtualize = request.virtualize_guard;
    options.anti_debug = request.anti_debug;
    options.anti_vm = request.anti_vm;
    options.memory_protection = request.memory_protection;
    options.import_protection = request.import_protection;
    options.licensing =
        runtime_config.has_license_secret || runtime_config.has_license_public_key;
    options.virtual_files = !runtime_config.virtual_files.empty();
    options.seed = request.seed;

    result.input_path = request.input_path;
    result.output_path = output_path;
    result.target_info = info;
    result.original_size = target.size();
    result.virtual_files_count = runtime_config.virtual_files.size();

    std::vector<uint8_t> payload_target = target;

    const std::vector<targetvm::FunctionRule> rules =
        resolve_function_rules(target, info, request);
    const bool selective = !rules.empty();

    auto count_total_vm_insns = [](const targetvm::Translation& t) -> size_t {
        size_t n = t.program.instructions.size();
        for (const vm::Program& extra : t.extra_programs) {
            n += extra.instructions.size();
        }
        return n;
    };

    // Target VM startup models a user-level entry point. Mach-O LC_MAIN
    // provides it directly; PE64 enters via its PE entry point (mainCRTStartup)
    // or discovered main; ELF uses a discovered main symbol or _start recovery.
    const bool has_target_entry =
        info.format == binary::Format::MachO ||
        (info.format == binary::Format::PE && info.entry_point != 0 &&
         info.entry_point != info.image_base) ||
        info.main_entry_point != 0;
    if (request.target_vm && has_target_entry) {
        report_progress(progress, 35,
                        selective ? "Translating/mutating selected functions..."
                                  : "Translating user machine code to TJVM bytecode...");
        const uint64_t target_seed =
            options.seed.has_value() ? (*options.seed == 0 ? 1ULL : *options.seed) : 0;
        targetvm::TranslateOptions t_opts;
        t_opts.seed = target_seed;
        t_opts.vm_count = std::clamp<uint32_t>(request.vm_count, 1, 8);
        t_opts.default_mode = request.default_vm_mode;
        t_opts.lock_key = request.lock_key;
        if (!t_opts.lock_key.has_value() && request.license_secret.has_value()) {
            t_opts.lock_key = license::derive_code_key(*request.license_secret);
        }
        t_opts.rules = rules;

        if (selective) {
            // Explicit function selection propagates errors instead of silently
            // shipping unprotected native code.
            targetvm::Translation translation =
                targetvm::translate_with_options(target, info, t_opts);
            result.target_vm_instructions = count_total_vm_insns(translation);
            result.target_vm_functions = translation.functions.size();
            result.mutated_functions = translation.mutated_functions.size();
            result.locked_functions = translation.locked_functions.size();
            result.vm_instances =
                (translation.program.instructions.empty() &&
                 translation.extra_programs.empty())
                    ? 0
                    : (1 + translation.extra_programs.size());
            result.selective_vm = true;
            options.target_vm_blob = std::move(translation.blob);

            report_progress(progress, 58, "Scrubbing selected protected functions...");
            const uint64_t scrub_seed = target_seed != 0 ? target_seed : random_u64();
            targetvm::scrub_code_ranges(payload_target, translation.scrub_ranges,
                                        scrub_seed, translation.preserved_ranges);
            targetvm::neutralize_init_arrays(payload_target, info);
            options.code_scrubbed = true;
        } else {
            try {
                targetvm::Translation translation =
                    targetvm::translate_with_options(target, info, t_opts);
                result.target_vm_instructions = count_total_vm_insns(translation);
                result.target_vm_functions = translation.functions.size();
                result.mutated_functions = translation.mutated_functions.size();
                result.locked_functions = translation.locked_functions.size();
                result.vm_instances =
                    (translation.program.instructions.empty() &&
                     translation.extra_programs.empty())
                        ? 0
                        : (1 + translation.extra_programs.size());
                options.target_vm_blob = std::move(translation.blob);

                report_progress(progress, 58, "Scrubbing original user machine code...");
                const uint64_t scrub_seed = target_seed != 0 ? target_seed : random_u64();
                try {
                    targetvm::scrub_user_code(payload_target, info, scrub_seed,
                                              translation.preserved_ranges);
                    targetvm::neutralize_init_arrays(payload_target, info);
                    options.code_scrubbed = true;
                } catch (const Error& error) {
                    result.warnings.push_back(
                        std::string("Payload code scrubbing unavailable: ") + error.what());
                    payload_target = target;
                    options.code_scrubbed = false;
                }
            } catch (const Error& error) {
                result.warnings.push_back(
                    std::string("Target user-function VM translation unavailable: ") + error.what());
            }
        }
    } else if (selective && !request.target_vm) {
        throw Error("cannot combine per-function protection with --no-target-vm");
    } else if (selective) {
        throw Error("selective function protection requires a discoverable main entry point");
    } else if (request.target_vm && info.format == binary::Format::ELF) {
        result.warnings.push_back(
            "Target user-function VM translation unavailable: "
            "could not locate main entry point");
    } else if (request.target_vm && info.format == binary::Format::PE) {
        result.warnings.push_back(
            "Target user-function VM translation unavailable: "
            "could not locate PE entry point or main symbol "
            "(provide /DEBUG .pdb, .map, or /EXPORT:main)");
    }

    report_progress(progress, 70, "Applying string/resource protection & runtime trailer...");
    auto collect_ranges = [&](bool enabled, auto finder,
                              std::vector<runtime::ByteRange>& out, bool& flag) {
        if (!enabled) return;
        out = finder(payload_target, info);
        if (!out.empty()) {
            runtime::ensure_payload_key(runtime_config);
            flag = true;
        }
    };
    collect_ranges(request.string_protection, runtime::find_string_ranges,
                   runtime_config.string_ranges, options.string_protection);
    collect_ranges(request.resource_protection, runtime::find_resource_ranges,
                   runtime_config.resource_ranges, options.resource_protection);
    result.string_ranges_count = runtime_config.string_ranges.size();
    result.resource_ranges_count = runtime_config.resource_ranges.size();

    if (options.string_protection || options.resource_protection) {
        runtime::apply_payload_protection(payload_target, runtime_config);
    }
    if (!runtime_config.empty()) {
        payload_target = runtime::append_config(std::move(payload_target), runtime_config);
    }

    report_progress(progress, 82, "Compressing, encrypting & assembling archive...");
    const std::vector<uint8_t> packed =
        pack::create_pack(shell_bytes, payload_target, options);

    report_progress(progress, 94, "Writing protected executable...");
    platform::write_file(output_path, packed);
    platform::make_executable(output_path);

    const auto footer_opt = pack::parse_footer(packed);
    if (!footer_opt.has_value()) {
        throw Error("internal error: produced archive has no footer");
    }
    result.footer = *footer_opt;
    result.output_file_size = packed.size();

    report_progress(progress, 100, "Done");
    return result;
}

InspectResult inspect_bytes(std::span<const uint8_t> bytes,
                            const std::string& symbols_path) {
    InspectResult result;
    result.file_size = bytes.size();
    if (const auto footer_opt = pack::parse_footer(bytes); footer_opt.has_value()) {
        result.is_protected = true;
        result.footer = *footer_opt;
        const pack::Unpacked unpacked = pack::unpack(bytes);
        runtime::Extracted extracted = runtime::extract_config(unpacked.payload);
        runtime::apply_payload_protection(extracted.payload, extracted.config);
        result.runtime_config = std::move(extracted.config);
        result.binary_info = binary::parse_binary(extracted.payload);
        if (!symbols_path.empty()) {
            const auto ext_syms =
                symbols::load_external_symbols(symbols_path, result.binary_info);
            symbols::merge_external_symbols(result.binary_info, ext_syms);
        }
        result.functions = targetvm::discover_functions(extracted.payload, result.binary_info);
        if (!unpacked.target_vm_blob.empty()) {
            try {
                result.target_vm_bundle = targetvm::parse_bundle(unpacked.target_vm_blob);
            } catch (const Error& error) {
                result.warnings.push_back(
                    std::string("Target VM bundle parse failed: ") + error.what());
            }
        }
        return result;
    }

    result.binary_info = binary::parse_binary(bytes);
    if (!symbols_path.empty()) {
        const auto ext_syms =
            symbols::load_external_symbols(symbols_path, result.binary_info);
        symbols::merge_external_symbols(result.binary_info, ext_syms);
    }
    result.functions = targetvm::discover_functions(bytes, result.binary_info);
    return result;
}

InspectResult inspect_file(const std::string& path,
                           const std::string& symbols_path) {
    const std::string effective_syms =
        !symbols_path.empty() ? symbols_path : symbols::auto_discover_symbols(path);
    return inspect_bytes(platform::read_file(path), effective_syms);
}

}  // namespace tajimari::packager
