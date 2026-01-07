# QuickJS-IDA Domain Integration: Feasibility Study & Design Document

**Author:** Claude Code Analysis
**Date:** January 2026
**Status:** Feasibility Assessment

---

## Executive Summary

This document assesses the feasibility of integrating a QuickJS JavaScript interpreter into IDA Pro via a Python plugin, exposing the ida-domain API to JavaScript code. The goal is to enable AI coding agents to generate JavaScript/TypeScript code for autonomous reverse engineering.

**Key Finding:** The integration is **highly feasible** with moderate effort. The ida-domain API is well-architected for this purpose, using patterns that map naturally to JavaScript. The main challenges are object lifetime management and iterator translation, both of which have straightforward solutions.

---

## 1. Problem Statement

### 1.1 Vision
AI coding agents will increasingly generate code to interact with tools rather than using tool-calling APIs. For reverse engineering with IDA Pro, we want agents to generate JavaScript/TypeScript code that:
- Queries disassembly, functions, basic blocks, and cross-references
- Reads and writes names, comments, and types
- Performs data flow and control flow analysis

### 1.2 Why JavaScript?
- TypeScript/JavaScript is the dominant ecosystem for AI-generated code
- Strong typing support (TypeScript) enables better code generation
- Familiar syntax for most developers
- QuickJS provides a lightweight, embeddable ES2020 interpreter

### 1.3 Requirements (from user clarification)
| Requirement | Decision |
|-------------|----------|
| Performance | Not critical for initial phase; higher-level operations |
| Async/Await | Synchronous execution only |
| API Scope | All of ida-domain; common subset OK for demo |
| Callbacks | One-way only (JS→IDA), no IDA→JS callbacks |
| State | Each script run is independent |

---

## 2. Architecture Overview

### 2.1 Component Stack

```
┌─────────────────────────────────────────────────────┐
│                    AI Agent                          │
│            (generates JavaScript code)               │
└────────────────────────┬────────────────────────────┘
                         │ JavaScript source
                         ▼
┌─────────────────────────────────────────────────────┐
│              IDA Plugin (Python)                     │
│  ┌───────────────────────────────────────────────┐  │
│  │           QuickJS Runtime (via quickjs-ng)    │  │
│  │  ┌─────────────────────────────────────────┐  │  │
│  │  │         JavaScript Code                 │  │  │
│  │  │   const db = ida.database;              │  │  │
│  │  │   for (const fn of db.functions) {      │  │  │
│  │  │     console.log(fn.name);               │  │  │
│  │  │   }                                     │  │  │
│  │  └─────────────────────────────────────────┘  │  │
│  │                      │                        │  │
│  │                      ▼ JS↔Python bridge       │  │
│  │  ┌─────────────────────────────────────────┐  │  │
│  │  │        ida-domain Bridge Layer          │  │  │
│  │  │   - JSDatabase, JSFunctions, etc.       │  │  │
│  │  │   - Object proxies & lifetime mgmt      │  │  │
│  │  │   - Iterator adapters                   │  │  │
│  │  └─────────────────────────────────────────┘  │  │
│  └───────────────────────────────────────────────┘  │
│                         │                            │
│                         ▼                            │
│  ┌───────────────────────────────────────────────┐  │
│  │              ida-domain (Python)              │  │
│  │   Database, Functions, Instructions, etc.     │  │
│  └───────────────────────────────────────────────┘  │
│                         │                            │
│                         ▼                            │
│  ┌───────────────────────────────────────────────┐  │
│  │              IDA Python SDK                   │  │
│  │   ida_funcs, ida_bytes, ida_hexrays, etc.     │  │
│  └───────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────┘
```

### 2.2 Execution Flow

1. **Script Submission:** Python plugin receives JavaScript source code
2. **Runtime Setup:** Create QuickJS context with ida-domain bindings
3. **Execution:** Run JavaScript synchronously
4. **Result Collection:** Extract return value and convert to Python
5. **Cleanup:** Destroy QuickJS context (no state persistence)

---

## 3. ida-domain API Analysis

### 3.1 API Surface Assessment

The ida-domain API consists of these major components:

| Component | Type | JS Mapping Complexity |
|-----------|------|----------------------|
| `Database` | Entry point | Low - single global |
| `Functions` | Collection manager | Medium - iterator support |
| `Instructions` | Collection manager | Medium - iterator support |
| `Segments` | Collection manager | Low |
| `Comments` | Collection manager | Low |
| `Names` | Collection manager | Low |
| `Xrefs` | Collection manager | Medium |
| `Strings` | Collection manager | Low |
| `Bytes` | Collection manager | Low |
| `Types` | Collection manager | Low |
| `FlowChart` | Analysis object | Medium - iterator support |
| `func_t` | IDA object wrapper | Medium - lifetime mgmt |
| `insn_t` | IDA object wrapper | Medium - lifetime mgmt |
| Dataclasses | Value objects | Low - JSON serializable |

### 3.2 Pattern Analysis

#### 3.2.1 Frozen Dataclasses (Easy to Map)

```python
# Python (ida-domain)
@dataclass(frozen=True)
class EntryInfo:
    ordinal: int
    address: ea_t
    name: str
    forwarder_name: str
```

```javascript
// JavaScript equivalent - plain object
const entry = {
    ordinal: 1,
    address: 0x401000n,  // BigInt for 64-bit addresses
    name: "main",
    forwarderName: ""
};
// Object.freeze(entry) for immutability (optional)
```

**Assessment:** Direct JSON serialization works. ida-domain's frozen dataclasses are ideal for JS interop.

#### 3.2.2 Collection Managers with Generators (Medium Complexity)

```python
# Python (ida-domain)
class Functions(DatabaseEntity):
    def get_all(self) -> Iterator[func_t]:
        for i in range(ida_funcs.get_func_qty()):
            func = ida_funcs.getn_func(i)
            if func:
                yield func
```

```javascript
// JavaScript equivalent
class Functions {
    *getAll() {
        const count = this._bridge.getFuncQty();
        for (let i = 0; i < count; i++) {
            const func = this._bridge.getNFunc(i);
            if (func) yield func;
        }
    }

    // Or as iterable for for..of loops
    [Symbol.iterator]() {
        return this.getAll();
    }
}

// Usage
for (const func of db.functions) {
    console.log(func.name);
}
```

**Assessment:** JavaScript generators (`function*`) map directly to Python generators. The `Symbol.iterator` protocol enables `for..of` loops.

#### 3.2.3 IDA Object Wrappers (Requires Careful Design)

```python
# Python (ida-domain warning)
# "avoid retaining references beyond the immediate context"
func = db.functions.get_at(0x401000)  # func_t* from IDA
# func may become invalid if database state changes
```

**Challenge:** `func_t`, `insn_t`, `segment_t` are C++ pointers that can become invalid.

**Solution:** Create JavaScript wrapper objects that:
1. Store the effective address (ea) as the stable identifier
2. Re-fetch the IDA object on each property access
3. Provide cached snapshots for bulk operations

```javascript
// JavaScript wrapper design
class FunctionProxy {
    constructor(bridge, startEa) {
        this._bridge = bridge;
        this._startEa = startEa;  // Stable identifier
    }

    // Re-fetch on access (safe but slower)
    get name() {
        return this._bridge.getFunctionName(this._startEa);
    }

    // Or: snapshot pattern for bulk reads
    snapshot() {
        return this._bridge.getFunctionSnapshot(this._startEa);
        // Returns: { name, signature, startEa, endEa, ... }
    }
}
```

#### 3.2.4 Properties with Lazy Evaluation (Easy)

```python
# Python
@property
def contents(self) -> bytes:
    return ida_bytes.get_strlit_contents(self.address, self.length, self.internal_type)
```

```javascript
// JavaScript getter
get contents() {
    return this._bridge.getStrlitContents(this.address, this.length, this.internalType);
}
```

**Assessment:** JavaScript getters are a direct equivalent.

#### 3.2.5 Method Decorators for Validation (Bridge Layer)

```python
# Python
@decorate_all_methods(check_db_open)
class Functions(DatabaseEntity):
    def get_at(self, ea):
        # Implicitly validated
```

**Solution:** Implement validation in the bridge layer:

```javascript
// Bridge layer validates before all calls
class FunctionsBridge {
    getAt(ea) {
        this._checkDbOpen();  // Throws if closed
        return this._pyFunctions.get_at(ea);
    }
}
```

---

## 4. QuickJS Integration Options

### 4.1 Python QuickJS Wrappers Comparison

| Library | Status | Python Binding | Notes |
|---------|--------|----------------|-------|
| [PetterS/quickjs](https://github.com/PetterS/quickjs) | Archived (Jan 2026) | Native C extension | Simple API, JSON for complex types |
| [QuickJS-NG](https://quickjs-ng.github.io/quickjs/) | Active | Community bindings | Modern fork, better maintained |
| [MicroQuickJS](https://github.com/bellard/mquickjs) | New (Dec 2025) | FFI-based | Very small (10KB RAM), needs custom bindings |

### 4.2 Recommended Approach: PetterS/quickjs (or fork)

Despite being archived, PetterS/quickjs provides the simplest integration path:

```python
from quickjs import Function, Context

# Simple function execution
fn = Function("analyze", """
    function analyze(funcEa) {
        const func = ida.functions.getAt(funcEa);
        return {
            name: func.name,
            signature: func.signature,
            numBlocks: func.flowchart.length
        };
    }
""")

result = fn(0x401000)  # Returns dict via JSON
```

**Key Features:**
- Simple types (int, float, string) converted directly
- Complex types (dict, list) converted via JSON
- Thread-safe with `Function` class
- Memory and time limits available

### 4.3 Exposing Python Functions to JavaScript

```python
from quickjs import Context

ctx = Context()

# Add Python callable to JS context
def get_function_at(ea):
    db = Database.open()  # Get current DB
    func = db.functions.get_at(ea)
    if func:
        return {
            'startEa': func.start_ea,
            'endEa': func.end_ea,
            'name': db.functions.get_name(func)
        }
    return None

ctx.add_callable("getFunctionAt", get_function_at)

# Now callable from JS
result = ctx.eval("""
    const func = getFunctionAt(0x401000);
    func.name;
""")
```

---

## 5. Detailed Design

### 5.1 Bridge Layer Architecture

```
ida_domain_js/
├── __init__.py           # Plugin entry point
├── runtime.py            # QuickJS runtime management
├── bridge/
│   ├── __init__.py
│   ├── database.py       # Database bridge
│   ├── functions.py      # Functions collection bridge
│   ├── instructions.py   # Instructions collection bridge
│   ├── segments.py       # Segments collection bridge
│   ├── xrefs.py          # Cross-references bridge
│   ├── types.py          # Type mappings (ea_t → BigInt, etc.)
│   └── iterators.py      # Iterator/generator adapters
├── builtins/
│   ├── ida.js            # Main ida namespace
│   └── console.js        # console.log implementation
└── typescript/
    └── ida.d.ts          # TypeScript declarations
```

### 5.2 Type Mappings

| Python Type | JavaScript Type | Notes |
|-------------|-----------------|-------|
| `int` (32-bit) | `number` | Direct conversion |
| `ea_t` (64-bit) | `bigint` | Use `0x401000n` syntax |
| `str` | `string` | UTF-8 encoding |
| `bytes` | `Uint8Array` | Binary data |
| `bool` | `boolean` | Direct |
| `None` | `null` | Direct |
| `list` | `Array` | Via JSON or element-wise |
| `dict` | `Object` | Via JSON |
| `dataclass` | `Object` (frozen) | Field-by-field mapping |
| `Iterator` | Generator/Array | See iterator section |
| `func_t*` | `FunctionProxy` | Wrapper with ea reference |
| `insn_t*` | `InstructionProxy` | Wrapper with ea reference |

### 5.3 Iterator Handling Strategy

**Option A: Eager Conversion (Simple, Memory-Heavy)**
```python
def get_all_functions():
    """Convert generator to list for JS"""
    return [func_to_js(f) for f in db.functions.get_all()]
```

**Option B: Lazy Iteration (Complex, Memory-Efficient)**
```python
class JSIterator:
    """Wrap Python iterator for JS consumption"""
    def __init__(self, py_iter):
        self._iter = py_iter

    def next(self):
        try:
            return {'value': next(self._iter), 'done': False}
        except StopIteration:
            return {'done': True}
```

```javascript
// JS side
const iter = ida.functions.getAll();
let result = iter.next();
while (!result.done) {
    console.log(result.value.name);
    result = iter.next();
}
```

**Recommendation:** Start with Option A for simplicity; add Option B for large datasets.

### 5.4 Sample JavaScript API Design

```typescript
// ida.d.ts - TypeScript declarations

declare namespace ida {
    interface Database {
        readonly path: string;
        readonly module: string;
        readonly architecture: string;
        readonly bitness: 32 | 64;
        readonly minimumEa: bigint;
        readonly maximumEa: bigint;

        readonly functions: Functions;
        readonly instructions: Instructions;
        readonly segments: Segments;
        readonly names: Names;
        readonly comments: Comments;
        readonly xrefs: Xrefs;
        readonly strings: Strings;
        readonly bytes: Bytes;
    }

    interface Functions extends Iterable<FunctionInfo> {
        getAt(ea: bigint): FunctionInfo | null;
        getAll(): FunctionInfo[];
        getByName(name: string): FunctionInfo | null;
        getBetween(start: bigint, end: bigint): FunctionInfo[];

        setName(func: FunctionInfo, name: string): boolean;
        getFlowchart(func: FunctionInfo): BasicBlock[];
        getDisassembly(func: FunctionInfo): string[];
        getPseudocode(func: FunctionInfo): string[];
        getCallers(func: FunctionInfo): FunctionInfo[];
        getCallees(func: FunctionInfo): FunctionInfo[];
        getLocalVariables(func: FunctionInfo): LocalVariable[];
    }

    interface FunctionInfo {
        readonly startEa: bigint;
        readonly endEa: bigint;
        readonly name: string;
        readonly signature: string;
        readonly flags: FunctionFlags;
    }

    interface BasicBlock {
        readonly startEa: bigint;
        readonly endEa: bigint;
        readonly predecessors: bigint[];
        readonly successors: bigint[];
    }

    interface Instruction {
        readonly ea: bigint;
        readonly mnemonic: string;
        readonly operands: Operand[];
        readonly bytes: Uint8Array;
    }

    // ... more interfaces

    const database: Database;
}
```

### 5.5 Example JavaScript Usage

```javascript
// Example 1: Find functions by pattern
const cryptoFuncs = [];
for (const func of ida.database.functions) {
    if (func.name.includes('crypt') || func.name.includes('aes')) {
        cryptoFuncs.push({
            name: func.name,
            address: func.startEa,
            callers: ida.database.functions.getCallers(func).length
        });
    }
}
console.log(JSON.stringify(cryptoFuncs, null, 2));

// Example 2: Analyze control flow
function analyzeCFG(funcEa) {
    const func = ida.database.functions.getAt(funcEa);
    if (!func) return null;

    const blocks = ida.database.functions.getFlowchart(func);
    const cfg = {
        entry: blocks[0]?.startEa,
        blockCount: blocks.length,
        edges: []
    };

    for (const block of blocks) {
        for (const succ of block.successors) {
            cfg.edges.push({
                from: block.startEa,
                to: succ
            });
        }
    }

    return cfg;
}

// Example 3: Cross-reference analysis
function findDataRefs(ea) {
    const refs = ida.database.xrefs.toEa(ea);
    return refs.filter(ref => !ref.isCode).map(ref => ({
        from: ref.fromEa,
        type: ref.type
    }));
}
```

---

## 6. Implementation Effort Estimate

### 6.1 Work Breakdown

| Component | Effort | Complexity | Notes |
|-----------|--------|------------|-------|
| **Core Infrastructure** ||||
| QuickJS Python wrapper setup | 2 days | Low | Use existing library |
| Runtime context management | 2 days | Low | Create/destroy contexts |
| Basic type marshalling | 3 days | Medium | Handle ea_t as BigInt |
| **Bridge Layer** ||||
| Database bridge | 1 day | Low | Properties only |
| Functions collection | 3 days | Medium | Iterators, proxies |
| Instructions collection | 2 days | Medium | Similar to Functions |
| Segments, Names, Comments | 2 days | Low | Simple mappings |
| Xrefs bridge | 2 days | Medium | Multiple methods |
| Strings, Bytes, Types | 2 days | Low | Simple mappings |
| FlowChart/BasicBlocks | 2 days | Medium | Iterator + graph |
| **Testing & Polish** ||||
| Unit tests | 3 days | Medium | Test each bridge |
| Integration tests | 2 days | Medium | End-to-end scripts |
| TypeScript declarations | 2 days | Low | .d.ts file |
| Documentation | 2 days | Low | Usage examples |

**Total Estimate:** ~4-5 weeks for full implementation

### 6.2 MVP Scope (1-2 weeks)

For a minimal viable demo:
1. Database properties (path, architecture, bitness)
2. Functions: `getAt`, `getAll`, `getByName`, `getName`
3. Instructions: `getAt`, `getBetween`
4. Basic iteration support (eager, convert to arrays)

---

## 7. Strengths of This Approach

### 7.1 Architecture Alignment

| ida-domain Pattern | JS Mapping | Quality |
|--------------------|------------|---------|
| Frozen dataclasses | Plain objects | Excellent |
| Property accessors | JS getters | Excellent |
| Generator iteration | JS generators | Excellent |
| Collection managers | JS classes | Good |
| Type hints | TypeScript | Excellent |

### 7.2 Benefits

1. **Clean API Design:** ida-domain already provides a well-structured domain API, avoiding raw idapython complexity

2. **Type Safety:** TypeScript declarations enable IDE autocomplete and type checking for AI-generated code

3. **Stateless Execution:** Each script run is independent, avoiding complex state management

4. **Synchronous Model:** No async/await complexity; matches IDA's synchronous nature

5. **Lightweight Runtime:** QuickJS is ~210KB, ES2020-compliant, with resource limits

6. **JSON Interop:** Complex results can be easily serialized back to Python/caller

---

## 8. Weaknesses and Mitigations

### 8.1 IDA Object Lifetime Risk

**Problem:** `func_t*`, `insn_t*` are C++ pointers that can become invalid if the database state changes.

**Mitigation:**
- Use effective address (ea) as stable identifier
- Re-fetch objects on property access (slower but safe)
- Provide `snapshot()` method for bulk reads
- Document that modifications during iteration are unsafe

### 8.2 Memory for Large Iterations

**Problem:** Eager conversion of iterators to arrays for large binaries (millions of instructions) could exhaust memory.

**Mitigation:**
- Implement lazy iterators for `getAll()` variants
- Add pagination: `getRange(start, limit)` methods
- Set memory limits on QuickJS runtime: `set_memory_limit()`

### 8.3 Limited Async Support

**Problem:** Long-running analyses could block IDA's UI.

**Mitigation:**
- Use `set_time_limit()` to abort runaway scripts
- For MVP, accept blocking; future work could add async
- Consider running QuickJS in a background thread (complex)

### 8.4 No Callbacks from IDA

**Problem:** Cannot register JavaScript handlers for IDA events (e.g., database changes).

**Mitigation:**
- Per requirements, this is one-way (JS→IDA) only
- Future work could add event queues polled by JS

### 8.5 QuickJS Python Bindings Maintenance

**Problem:** PetterS/quickjs is archived.

**Mitigation:**
- Fork and maintain if needed (simple codebase)
- Alternatively, build bindings for QuickJS-NG
- MicroQuickJS is another option with custom FFI bindings

---

## 9. Alternative Approaches Considered

### 9.1 V8/Node.js Embedding

**Pros:** Full ES2023+, massive ecosystem, async support
**Cons:** Large binary (~20MB), complex integration, overkill for this use case

**Verdict:** Rejected - too heavyweight

### 9.2 Deno/Bun Embedding

**Pros:** Modern runtimes, TypeScript native
**Cons:** Not designed for embedding, large footprint

**Verdict:** Rejected - not suitable for embedding

### 9.3 Pure TypeScript (compile to Python)

**Pros:** Type safety, no runtime needed
**Cons:** Complex toolchain, no dynamic evaluation

**Verdict:** Rejected - too complex, loses dynamic evaluation

### 9.4 WebAssembly Interpreter

**Pros:** Sandboxed, any source language
**Cons:** Complex ABI, no source-level debugging

**Verdict:** Rejected - too low-level for this use case

---

## 10. Conclusion

Integrating QuickJS with ida-domain is **highly feasible** and **well-suited** to the goal of enabling AI agents to generate JavaScript for IDA automation.

### Key Findings:

1. **ida-domain is well-designed for bridging:** Frozen dataclasses, properties, and generators all map naturally to JavaScript patterns.

2. **QuickJS provides the right balance:** Lightweight, ES2020-compliant, embeddable, with Python bindings available.

3. **Main challenges are solvable:** Object lifetimes can be managed with ea-based proxies; iterators can be adapted with lazy evaluation.

4. **Estimated effort is reasonable:** 4-5 weeks for full implementation, 1-2 weeks for MVP.

### Recommended Next Steps:

1. **Week 1:** Set up QuickJS Python integration, implement basic Database/Functions bridge
2. **Week 2:** Add Instructions, Xrefs, and iteration support
3. **Week 3:** Complete remaining collections, add FlowChart support
4. **Week 4:** TypeScript declarations, testing, documentation
5. **Week 5:** Polish, edge cases, performance optimization

---

## Appendix A: References

- [QuickJS Official](https://bellard.org/quickjs/)
- [QuickJS-NG Documentation](https://quickjs-ng.github.io/quickjs/)
- [PetterS/quickjs Python Wrapper](https://github.com/PetterS/quickjs)
- [MicroQuickJS](https://github.com/bellard/mquickjs)
- [ida-domain Repository](https://github.com/your-org/ida-domain)
- [IDA Python SDK Documentation](https://www.hex-rays.com/products/ida/support/idapython_docs/)

---

## Appendix B: Prototype Code Sketch

### B.1 Plugin Entry Point

```python
# ida_domain_js/__init__.py
from quickjs import Context
from .bridge import create_ida_bindings

class IdaJSPlugin:
    """IDA plugin that provides JavaScript scripting via QuickJS."""

    def __init__(self):
        self.db = None

    def run_script(self, js_source: str) -> dict:
        """Execute JavaScript code with ida-domain bindings."""
        ctx = Context()
        ctx.set_memory_limit(256 * 1024 * 1024)  # 256MB
        ctx.set_time_limit(60)  # 60 seconds

        # Inject ida namespace
        create_ida_bindings(ctx, self.db)

        # Execute and return result
        result = ctx.eval(js_source)
        return result
```

### B.2 Functions Bridge

```python
# ida_domain_js/bridge/functions.py
from ida_domain import Database

def create_functions_bridge(ctx, db: Database):
    """Create JavaScript bindings for Functions collection."""

    def js_get_function_at(ea: int):
        func = db.functions.get_at(ea)
        if func is None:
            return None
        return {
            'startEa': func.start_ea,
            'endEa': func.end_ea,
            'name': db.functions.get_name(func),
            'signature': db.functions.get_signature(func) or ''
        }

    def js_get_all_functions():
        return [
            {
                'startEa': f.start_ea,
                'endEa': f.end_ea,
                'name': db.functions.get_name(f)
            }
            for f in db.functions
        ]

    def js_get_function_by_name(name: str):
        func = db.functions.get_function_by_name(name)
        if func is None:
            return None
        return {
            'startEa': func.start_ea,
            'endEa': func.end_ea,
            'name': name
        }

    ctx.add_callable('_ida_functions_getAt', js_get_function_at)
    ctx.add_callable('_ida_functions_getAll', js_get_all_functions)
    ctx.add_callable('_ida_functions_getByName', js_get_function_by_name)
```

### B.3 JavaScript Namespace

```javascript
// ida_domain_js/builtins/ida.js
const ida = {
    database: {
        get functions() {
            return {
                getAt(ea) {
                    return _ida_functions_getAt(Number(ea));
                },
                getAll() {
                    return _ida_functions_getAll();
                },
                getByName(name) {
                    return _ida_functions_getByName(name);
                },
                [Symbol.iterator]() {
                    const all = this.getAll();
                    return all[Symbol.iterator]();
                }
            };
        }
    }
};
```

---

## Appendix C: TypeScript Declaration File

```typescript
// ida.d.ts
declare namespace ida {
    interface Database {
        readonly path: string;
        readonly module: string;
        readonly architecture: string;
        readonly bitness: 32 | 64;
        readonly minimumEa: bigint;
        readonly maximumEa: bigint;
        readonly md5: string;
        readonly sha256: string;

        readonly functions: FunctionsCollection;
        readonly instructions: InstructionsCollection;
        readonly segments: SegmentsCollection;
        readonly names: NamesCollection;
        readonly comments: CommentsCollection;
        readonly xrefs: XrefsCollection;
        readonly strings: StringsCollection;
        readonly bytes: BytesCollection;
        readonly types: TypesCollection;
    }

    interface FunctionsCollection {
        getAt(ea: bigint): FunctionInfo | null;
        getAll(): FunctionInfo[];
        getBetween(start: bigint, end: bigint): FunctionInfo[];
        getByName(name: string): FunctionInfo | null;

        setName(func: FunctionInfo, name: string): boolean;
        getFlowchart(func: FunctionInfo): BasicBlock[];
        getInstructions(func: FunctionInfo): Instruction[];
        getDisassembly(func: FunctionInfo): string[];
        getPseudocode(func: FunctionInfo): string[];
        getCallers(func: FunctionInfo): FunctionInfo[];
        getCallees(func: FunctionInfo): FunctionInfo[];
        getLocalVariables(func: FunctionInfo): LocalVariable[];

        [Symbol.iterator](): IterableIterator<FunctionInfo>;
        readonly length: number;
    }

    interface FunctionInfo {
        readonly startEa: bigint;
        readonly endEa: bigint;
        readonly name: string;
        readonly signature: string;
        readonly flags: number;
    }

    interface BasicBlock {
        readonly id: number;
        readonly startEa: bigint;
        readonly endEa: bigint;
        readonly type: number;
        readonly predecessors: number[];
        readonly successors: number[];
    }

    interface InstructionsCollection {
        getAt(ea: bigint): Instruction | null;
        getBetween(start: bigint, end: bigint): Instruction[];

        [Symbol.iterator](): IterableIterator<Instruction>;
    }

    interface Instruction {
        readonly ea: bigint;
        readonly size: number;
        readonly mnemonic: string;
        readonly operandCount: number;
        readonly bytes: Uint8Array;
        readonly disassembly: string;
    }

    interface XrefsCollection {
        toEa(ea: bigint): XrefInfo[];
        fromEa(ea: bigint): XrefInfo[];
        callsToEa(ea: bigint): bigint[];
        callsFromEa(ea: bigint): bigint[];
    }

    interface XrefInfo {
        readonly fromEa: bigint;
        readonly toEa: bigint;
        readonly isCode: boolean;
        readonly type: number;
    }

    interface LocalVariable {
        readonly index: number;
        readonly name: string;
        readonly type: string;
        readonly size: number;
        readonly isArgument: boolean;
        readonly isResult: boolean;
    }

    interface StringItem {
        readonly address: bigint;
        readonly length: number;
        readonly contents: string;
    }

    // Global database instance
    const database: Database;
}

// Console API
declare function print(...args: any[]): void;
declare const console: {
    log(...args: any[]): void;
    error(...args: any[]): void;
    warn(...args: any[]): void;
};
```
