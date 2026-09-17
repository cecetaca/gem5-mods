/*
 * vec_offload.hh — interface between the RISC-V ISA's vector-offload
 * decode path and an external vector unit backend (e.g. the act-gem5
 * ActUnit bridge, built via EXTRAS).
 *
 * When RiscvISA.vector_offload is set, RVV macro-ops decode to a single
 * VecOffloadMicroInst (no LMUL cracking); at commit the micro-op builds
 * a VecOffloadRecord and hands it to the registered backend. The backend
 * normalizes the raw encoding fields (vfunct6/funct3) into its own op
 * ids — this header stays binding-agnostic.
 *
 * Phase-1 process-wide hookup: one backend, one offloading hart.
 */

#ifndef __ARCH_RISCV_INSTS_VEC_OFFLOAD_HH__
#define __ARCH_RISCV_INSTS_VEC_OFFLOAD_HH__

#include <cstdint>

namespace gem5
{

class ThreadContext;

namespace RiscvISA
{

struct VecOffloadRecord
{
    // raw identifying encoding (normalized by the backend)
    uint32_t rawInst = 0;    // full 32-bit instruction word
    uint8_t vfunct6 = 0;     // bits 31:26
    uint8_t funct3 = 0;      // bits 14:12 (OPIVV/OPFVV/OPMVV/OPIVI/...)
    uint8_t opClass = 0;     // VecOffloadOpClass below
    // operands
    uint8_t vd = 0;
    uint8_t vs1 = 0;         // vs1 / rs1 index / simm5, by funct3
    uint8_t vs2 = 0;
    uint8_t vm = 0;          // 0 = masked by v0
    // vector configuration at decode
    uint8_t vsew = 0;        // vtype encoding
    uint8_t vlmul = 0;       // vtype encoding (3 bits, fractional incl.)
    uint8_t vta = 0;
    uint8_t vma = 0;
    uint32_t vl = 0;         // up to 2**17 elements (LMUL=8, VLEN=512Ki)
    uint32_t vstart = 0;     // phase 1: always 0, still carried
    // scalar operand value (.vx/.vf forms), read at execute
    uint64_t scalar = 0;
};

enum class VecMemMode : uint8_t
{
    Unit = 0,
    Strided = 1,
    Indexed = 2,     // ordered and unordered (executed sequentially)
    Fof = 4,         // unit-stride fault-only-first
    // Whole-register load/store (vl<n>re<eew>.v, vs<n>r.v): a raw
    // contiguous copy of nf whole registers that ignores vl and vtype.
    // The compiler emits these to SPILL vector registers, so a kernel
    // with enough live vector values needs them even though the source
    // never mentions them. Carried as its own mode because the record's
    // vl and EEW cannot come from vtype: the transfer is always
    // nf * VLENB bytes.
    Whole = 5,
    // vlm.v / vsm.v: load or store a MASK register as ceil(vl/8) bytes.
    // Like Whole it ignores vtype's SEW, but its length is neither vl
    // elements nor a whole register -- it is the mask's byte count.
    // Our VRF keeps mask bits contiguously from the register's bit 0,
    // so a unit-stride byte transfer of those low bytes is exactly the
    // architectural definition.
    Mask = 6,
};

enum VecOffloadOpClass : uint8_t
{
    VecOffloadArith = 0,
    VecOffloadLoad = 1,
    VecOffloadStore = 2,
    VecOffloadToScalar = 3,
    VecOffloadConfig = 4,
    // A move whose source is a vector REGISTER: vmv.v.v, the vmerge
    // forms, and the whole-register vmvNr.v. Kept distinct from
    // arithmetic because such a move may need a path the execution
    // datapath does not have -- an in-memory array that computes in
    // place has no register-to-register route -- so the external unit
    // may have to run it as a transfer through its load/store engine.
    // The unmasked vmv.v.x / vmv.v.i splats are NOT in this class:
    // their source is a scalar or an immediate from the CPU.
    VecOffloadCopy = 5,
};

class VecOffloadBackend
{
  public:
    virtual ~VecOffloadBackend() = default;

    // Fire-and-forget offload of an arithmetic (VRF-internal) record.
    // Called from the commit stage as the instruction retires, in
    // program order. The caller must have checked arithQueueFull()
    // first: this path does not park.
    virtual void issueArith(const VecOffloadRecord &rec) = 0;

    // True while the bounded offload queue cannot accept another
    // arithmetic record; the commit stage stalls the instruction at
    // the ROB head and retries each cycle (the honest backpressure
    // path -- an unbounded queue would hide it).
    virtual bool arithQueueFull() = 0;

    // Vector-to-scalar (deferred wakeup): the query micro-op issues the
    // record at the ROB head (fire-and-forget, program order); the
    // dependent collect micro-op is an uncacheable load from the
    // backend's response device, so younger instructions keep executing
    // while the response is pending. At most one query is outstanding
    // (the collect load must commit before the next query reaches the
    // head).
    virtual void v2sIssueQuery(const VecOffloadRecord &rec) = 0;
    // VA of the response device word for the pending query; lazily maps
    // the device page into the SE process on first use.
    virtual uint64_t v2sLoadVAddr(ThreadContext *tc) = 0;

    // Vector memory: the external unit owns address generation and
    // element traffic; gem5 services its requests. The instruction
    // still blocks at the ROB head for the whole transfer (phase-1
    // ordering pessimism retained). First call for a dynamic seqNum
    // starts the access; returns true while incomplete. base/stride
    // are architectural register values read at the ROB head.
    // rec.funct3 carries the raw mem width bits (14:12); segment nf
    // comes from rec.rawInst bits 31:29.
    virtual bool vecMemBlocked(uint64_t seqNum,
                               const VecOffloadRecord &rec,
                               ThreadContext *tc, uint64_t base,
                               uint64_t stride, bool isStore,
                               VecMemMode mode) = 0;

    // Valid at execute() of a fault-only-first op that unblocked: the
    // number of elements completed before the first faulting element
    // (the new vl).
    virtual uint32_t consumeFofVl() = 0;

    // Decoupled vector memory (default): the instruction hands the
    // access off at the commit point and retires immediately; ordering
    // against the scalar memory stream is enforced by the external
    // memory interlock (cpu/external_mem_interlock.hh), whose ranges
    // the backend registers per in-flight access.
    virtual void vecMemIssue(const VecOffloadRecord &rec,
                             ThreadContext *tc, uint64_t base,
                             uint64_t stride, bool isStore,
                             VecMemMode mode) = 0;

    // Current value of the vector-to-scalar response word (used when a
    // CPU model completes the collect load with a null packet).
    virtual uint64_t v2sPeekValue() = 0;

    // True while any vector load or store handed off earlier has not
    // finished its memory traffic. The interlock orders the CPU's
    // timing accesses against those transfers, but an emulated system
    // call reads and writes guest memory functionally and never asks
    // it, so a syscall must wait for this to clear (SystemOp).
    virtual bool vecMemBusy() const = 0;

    // True while the unit owes anything at all: an arithmetic record,
    // a parked one, or a memory op. A `fence` waits for this (see
    // FenceBase), so a timed region closed by one charges the vector
    // work it issued.
    virtual bool vecBusy() const = 0;
};

// Process-wide state (phase 1: single backend / single offloading hart).
// `enabled` is set from the RiscvISA.vector_offload param at ISA
// construction; the backend registers itself at construction time.
struct VecOffload
{
    static bool enabled;
    // decoupled vector memory (retire at issue + address-range
    // interlock) vs the blocking A/B baseline
    static bool decoupledMem;
    // Read the offload record's vl/vtype from committed MiscReg storage
    // rather than from the PCState. Needed on MinorCPU, where the
    // PCState copy is unreliable after a trimming vsetvl; WRONG on O3,
    // where a younger vsetvl can execute speculatively and update the
    // storage before an older offload micro-op commits. The config sets
    // it per CPU model.
    static bool vconfFromStorage;
    // Send element-wise moves and merges (vmv.v.v, masked vmerge /
    // vfmerge) to the unit's execution datapath as ordinary
    // arithmetic, so they take their per-opcode latency. Only a unit
    // whose datapath implements them (the native vexec_c core) can
    // take this; the pure-CHP core cannot, and without it they
    // travel as register-to-register copies through the load/store
    // unit, whose cost is a buffer transfer rather than a price.
    static bool movesInExec;
    static VecOffloadBackend *backend;
};

inline bool vecOffloadActive() { return VecOffload::enabled; }

// vfredseg32.vs, the one custom-0 encoding the external unit executes
// (funct3 5, funct7 0x11). It borrows RVV's register fields, so a record
// built from it reads correctly -- but funct3 5 means OPFVF everywhere
// else, and rs1 here names a VECTOR register. Without this test the
// offload micro-op would declare a source dependency on f[rs1] and read
// that register as a scalar operand: a false RAW edge in a cycle model,
// on an instruction that has no scalar operand at all.
inline bool
isVfredseg32(uint32_t rawInst)
{
    return (rawInst & 0x7f) == 0x0b &&
           ((rawInst >> 12) & 0x7) == 0x5 &&
           ((rawInst >> 25) & 0x7f) == 0x11;
}

} // namespace RiscvISA
} // namespace gem5

#endif // __ARCH_RISCV_INSTS_VEC_OFFLOAD_HH__
