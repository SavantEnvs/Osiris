// Fuzz Osiris's config-file loader: the bytes of `default.cfg` (the only external data the
// project parses) go through the real Config<HookContext>::update() Load path, exactly as the
// product drives it after Config::performFileOperation() has read the file into the buffer:
// Config::finishLoadFromFile -> ConfigSchema::performConversion(ConfigFromString), which walks
// every Combat/Hud/Visuals/Sound object and stores the parsed values.
//
// The loaded configuration is then saved through the same update() path (autoSaveScheduled ->
// prepareSaveToFile -> ConfigToString) and the saved text loaded again: what Osiris writes must
// load back to the same variable values, or the next game start would read a different config.
//
// The hook context is a small fake, as in Tests/FunctionalTests/Config/ConfigCompatibilityTests.cpp
// (minus gmock): config() stores variables in a ConfigVariables, gui() is a no-op. No file I/O:
// Config::init()/performFileOperation() build paths under $HOME and do raw syscalls, so the
// harness puts the input where loadFromFile() would have.
//
// State: every iteration builds a fresh FakeHookContext and Config; the file buffer is a static
// array that is fully rewritten (and bounded by bufferUsedBytes) before each use.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <type_traits>

#include <Config/Config.h>
#include <Config/ConfigState.h>
#include <Config/ConfigVariables.h>
#include <Config/ConfigVariableTypes.h>
#include <MemoryAllocation/MemoryAllocatorBase.h>

namespace {

struct FakeGui {
    void updateFromConfig() noexcept {}
};

struct FakeConfig {
    ConfigVariables vars;

    template <typename V>
    auto getVariable() noexcept { return vars.getVariableValue<V>(); }

    template <typename V>
    void setVariableWithoutAutoSave(typename V::ValueType v) noexcept { vars.storeVariableValue<V>(v); }
};

struct FakeHookContext {
    ConfigState state;
    FakeConfig cfg;
    FakeGui g;

    ConfigState& configState() noexcept { return state; }
    FakeConfig& config() noexcept { return cfg; }
    FakeGui& gui() noexcept { return g; }
};

char8_t buffer[build::kConfigFileBufferSize];

void load(FakeHookContext& ctx, Config<FakeHookContext>& config, std::size_t size)
{
    ctx.state.fileOperationBuffer = buffer;
    ctx.state.bufferUsedBytes = size;
    ctx.state.currentFileOperation = ConfigFileOperation::Load;
    config.update();
}

bool sameValues(FakeConfig& a, FakeConfig& b)
{
    bool same = true;
    ConfigVariableTypes::forEach([&] <typename V> (std::type_identity<V>) {
        if (!(a.getVariable<V>() == b.getVariable<V>()))
            same = false;
    });
    return same;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    // Config::loadFromFile() preads at most kConfigFileBufferSize bytes, so a larger file reaches
    // finishLoadFromFile() truncated to exactly that many. Its "file must fit into a buffer" assert is
    // compiled out in the Release (NDEBUG) build this harness matches, so a full buffer is parsed too.
    if (size > build::kConfigFileBufferSize)
        size = build::kConfigFileBufferSize;

    std::memcpy(buffer, data, size);
    FakeHookContext ctx;
    Config<FakeHookContext> config{ctx};
    load(ctx, config, size);

    // Save what was loaded, as the product's auto-save does.
    ctx.state.autoSaveScheduled = true;
    config.update();
    // ConfigToString writes into the kConfigFileBufferSize buffer, so saved <= kConfigFileBufferSize;
    // a full buffer loads back in Release, and a save truncated by it trips the equality check below.
    const std::size_t saved = ctx.state.bufferUsedBytes;

    FakeHookContext reloaded;
    Config<FakeHookContext> reloadedConfig{reloaded};
    load(reloaded, reloadedConfig, saved);
    if (!sameValues(ctx.cfg, reloaded.cfg))
        __builtin_trap();  // a saved config loads back to different values
    return 0;
}

// Config allocates through MemoryAllocatorBase; the product backs it with its own arena, the tests
// with malloc (Tests/Mocks/MockMemoryAllocator.h).
std::byte* MemoryAllocatorBase::allocate(std::size_t size) noexcept
{
    return static_cast<std::byte*>(std::malloc(size));
}

void MemoryAllocatorBase::deallocate(std::byte* memory, std::size_t) noexcept
{
    std::free(memory);
}
