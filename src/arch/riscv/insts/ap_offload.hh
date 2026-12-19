/*
 * ap_offload.hh -- interface between the RISC-V ISA and an external
 * associative processor (AP), e.g. the AP chain that the act-gem5
 * ActUnit bridge hosts (built via EXTRAS).
 *
 * The AP instructions are the ones that the ap_mlir compiler emits
 * (include/ap.inc in that repository has the encoding table): the
 * custom-0 opcode (0x0b) for the AP operations and the custom-1 opcode
 * (0x2b) for ap_run. When RiscvISA.ap_offload is set, the decoder gives
 * each of them one ApOffloadInst. The CPU does nothing for them but
 * read their source registers and, for a read or a count, write rd: the
 * registered backend does the operation.
 *
 * This header knows the encoding only as far as the CPU needs it: which
 * registers an instruction reads, if it writes rd, and if it moves
 * memory. The meaning of each operation stays in the backend.
 */

#ifndef __ARCH_RISCV_INSTS_AP_OFFLOAD_HH__
#define __ARCH_RISCV_INSTS_AP_OFFLOAD_HH__

#include <cstdint>
#include <string>

#include "arch/riscv/insts/static_inst.hh"

namespace gem5
{

class ThreadContext;

namespace RiscvISA
{

struct ApOffloadRecord
{
    uint32_t rawInst = 0;
    bool run = false;     // ap_run (custom-1): `a` is the identifier
    uint8_t funct3 = 0;
    // funct7 in the R format, funct2 in the R4 format, 0 in the I format
    uint8_t variant = 0;
    // The values of rs1, rs2 and rs3, read at the commit point. In the I
    // format, `b` is the sign-extended immediate.
    uint32_t a = 0;
    uint32_t b = 0;
    uint32_t c = 0;
};

class ApOffloadBackend
{
  public:
    virtual ~ApOffloadBackend() = default;

    // True while the bounded queue of the AP cannot take one more
    // instruction: the commit stage holds the instruction at the head
    // and tries again each cycle. The backend sees the instruction, so
    // it can also hold an array load while an older array store to the
    // same bytes is not yet in memory.
    virtual bool queueFull(const ApOffloadRecord &rec) = 0;

    // An instruction with no result for the CPU. Called from the
    // commit stage as the instruction retires, in program order, after
    // queueFull() gave false.
    virtual void issue(const ApOffloadRecord &rec, ThreadContext *tc) = 0;

    // An instruction that the CPU must wait for: one that writes rd (a
    // read, a count) or one that moves an array between memory and the
    // AP. Called each cycle at the head of the ROB. The first call for
    // a sequence number starts the operation; the function gives true
    // while the operation is not complete.
    virtual bool blocked(uint64_t seqNum, const ApOffloadRecord &rec,
                         ThreadContext *tc) = 0;

    // The result of the last operation that blocked() completed.
    virtual uint32_t result() = 0;

    // True while the AP has work that the CPU gave it. A `fence` waits
    // for this.
    virtual bool busy() const = 0;
};

// Process-wide state: one backend and one hart that uses it. `enabled`
// comes from the RiscvISA.ap_offload parameter; the backend registers
// itself when it is constructed.
struct ApOffload
{
    static bool enabled;
    static ApOffloadBackend *backend;
};

// True for the instruction words of ap.inc.
bool isApInst(uint32_t rawInst);

class ApOffloadInst : public RiscvStaticInst
{
  private:
    RegId srcRegIdxArr[3];
    RegId destRegIdxArr[1];
    ApOffloadRecord rec;
    // The register number of each operand of the record, or -1.
    int regs[3];
    bool waits;   // the CPU waits at the head of the ROB: blocked()
    // ap_load: it goes to the AP queue at commit, after the older
    // stores of the CPU are in memory.
    bool drains = false;

    ApOffloadRecord record(ThreadContext *tc) const;

  public:
    ApOffloadInst(ExtMachInst _machInst);
    Fault execute(ExecContext *, trace::InstRecord *) const override;
    bool commitBlocked(uint64_t seqNum, ThreadContext *tc) const override;
    bool commitOffload(uint64_t seqNum, ThreadContext *tc) const override;
    std::string generateDisassembly(
        Addr pc, const loader::SymbolTable *symtab) const override;
};

} // namespace RiscvISA
} // namespace gem5

#endif // __ARCH_RISCV_INSTS_AP_OFFLOAD_HH__
