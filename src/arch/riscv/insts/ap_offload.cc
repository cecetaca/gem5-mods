/*
 * ap_offload.cc -- the AP instructions of the ap_mlir compiler, as
 * instructions that an external unit executes. See ap_offload.hh.
 */

#include "arch/riscv/insts/ap_offload.hh"

#include <sstream>

#include "arch/riscv/regs/int.hh"
#include "arch/riscv/utility.hh"
#include "base/logging.hh"
#include "cpu/exec_context.hh"
#include "cpu/thread_context.hh"

namespace gem5
{

namespace RiscvISA
{

bool ApOffload::enabled = false;
ApOffloadBackend *ApOffload::backend = nullptr;

namespace
{

const uint32_t Custom0 = 0x0b;
const uint32_t Custom1 = 0x2b;

// The instruction formats of ap.inc, by funct3: R4 has a third source
// register in bits 31:27 and a 2-bit variant; I has an immediate.
enum Format { R, R4, I };
const Format formats[8] = { R, R4, I, R4, R4, R4, R, R };

uint32_t funct3Of(uint32_t inst) { return (inst >> 12) & 0x7; }
uint32_t funct7Of(uint32_t inst) { return inst >> 25; }
uint32_t funct2Of(uint32_t inst) { return (inst >> 25) & 0x3; }

const char *
mnemonicOf(uint32_t inst)
{
    if ((inst & 0x7f) == Custom1)
        return "ap_run";
    const uint32_t f3 = funct3Of(inst);
    const uint32_t variant =
        formats[f3] == R4 ? funct2Of(inst) :
        formats[f3] == R ? funct7Of(inst) : 0;
    static const char *names[8][7] = {
        { "ap_read" },
        { "ap_write_reg", "ap_write_subarrays", "ap_load", "ap_store" },
        { "ap_write" },
        { "ap_search", nullptr, "ap_masked_search" },
        { "ap_searchacc", nullptr, "ap_masked_searchacc" },
        { "ap_update", "ap_update_inv", "ap_update_adjacent" },
        { "ap_write_tags", "ap_write_tags_inv", "ap_write_tags_adjacent",
          "ap_consume_bcast" },
        { "ap_broadcast_tags", "ap_popcount", "ap_redsum_chain",
          "ap_set_tags", "ap_masked_set_tags", "ap_popcount_chain",
          "ap_popcount_shift_chain" },
    };
    const char *name = variant < 7 ? names[f3][variant] : nullptr;
    return name ? name : "ap_unknown";
}

} // anonymous namespace

bool
isApInst(uint32_t inst)
{
    const uint32_t opcode = inst & 0x7f;
    return opcode == Custom0 || (opcode == Custom1 && funct3Of(inst) == 0);
}

ApOffloadInst::ApOffloadInst(ExtMachInst _machInst)
    : RiscvStaticInst(mnemonicOf(_machInst.instBits), _machInst, IntAluOp)
{
    setRegIdxArrays(
        reinterpret_cast<RegIdArrayPtr>(
            &std::remove_pointer_t<decltype(this)>::srcRegIdxArr),
        reinterpret_cast<RegIdArrayPtr>(
            &std::remove_pointer_t<decltype(this)>::destRegIdxArr));
    _numSrcRegs = 0;
    _numDestRegs = 0;

    const uint32_t inst = _machInst.instBits;
    rec.rawInst = inst;
    rec.run = (inst & 0x7f) == Custom1;
    rec.funct3 = rec.run ? 0 : funct3Of(inst);
    const Format format = rec.run ? I : formats[rec.funct3];
    rec.variant = format == R4 ? funct2Of(inst) :
                  format == R ? funct7Of(inst) : 0;
    // the immediate, sign-extended
    rec.b = uint32_t(int32_t(inst) >> 20);

    regs[0] = rec.run ? -1 : (inst >> 15) & 0x1f;
    regs[1] = format == I ? -1 : (inst >> 20) & 0x1f;
    regs[2] = format == R4 ? (inst >> 27) & 0x1f : -1;
    // Declared for rename and dependence tracking. The values are read
    // at the commit point, through the ThreadContext.
    for (int reg : regs) {
        if (reg > 0)
            setSrcRegIdx(_numSrcRegs++, intRegClass[reg]);
    }

    const bool result = !rec.run &&
        (rec.funct3 == 0 ||
         // the counts: of a subarray, and of the count unit of the chain
         (rec.funct3 == 7 && (rec.variant == 1 || rec.variant == 2 ||
                              rec.variant == 5 || rec.variant == 6)));
    // ap_store holds the head of the ROB until memory has the array.
    // ap_load gives the CPU nothing, so it goes to the AP queue at
    // commit as the AP operations do; it only needs the older stores
    // of the CPU to be in memory (commitBlocked).
    const bool memory =
        !rec.run && rec.funct3 == 1 && rec.variant == 3;
    drains = !rec.run && rec.funct3 == 1 && rec.variant == 2;
    waits = result || memory;
    const uint32_t rd = (inst >> 7) & 0x1f;
    if (result && rd != 0)
        setDestRegIdx(_numDestRegs++, intRegClass[rd]);

    // The commit stages test isVector() before they call the offload
    // hooks (commitOffload, and on MinorCPU the wait for the older
    // stores), so the AP instructions carry the flag too.
    flags[IsVector] = true;
    flags[IsInteger] = true;
    if (waits) {
        // Executes at the head of the ROB, after commitBlocked().
        flags[IsNonSpeculative] = true;
    }
    if (memory) {
        // The array move is this hart's memory access: no scalar
        // access goes past it.
        flags[IsReadBarrier] = true;
        flags[IsWriteBarrier] = true;
    }
}

ApOffloadRecord
ApOffloadInst::record(ThreadContext *tc) const
{
    ApOffloadRecord r = rec;
    uint32_t *values[3] = { &r.a, &r.b, &r.c };
    for (int i = 0; i < 3; i++) {
        if (regs[i] > 0)
            *values[i] = tc->getReg(intRegClass[regs[i]]);
        else if (regs[i] == 0)
            *values[i] = 0;
    }
    if (rec.run)
        r.a = rec.b;   // the identifier of the microprogram
    return r;
}

bool
ApOffloadInst::commitBlocked(uint64_t seqNum, ThreadContext *tc) const
{
    panic_if(!ApOffload::backend,
             "ap_offload is enabled but no ApOffloadBackend is registered");
    if (drains)
        return true;    // asked only while older stores are not in memory
    return waits && ApOffload::backend->blocked(seqNum, record(tc), tc);
}

bool
ApOffloadInst::commitOffload(uint64_t seqNum, ThreadContext *tc) const
{
    panic_if(!ApOffload::backend,
             "ap_offload is enabled but no ApOffloadBackend is registered");
    if (waits)
        return true;    // done in commitBlocked()
    const ApOffloadRecord r = record(tc);
    if (ApOffload::backend->queueFull(r))
        return false;   // bounded queue: hold at the head and try again
    ApOffload::backend->issue(r, tc);
    return true;
}

Fault
ApOffloadInst::execute(ExecContext *xc, trace::InstRecord *traceData) const
{
    if (_numDestRegs) {
        // The operation completed while the instruction was at the
        // head of the ROB.
        const RegVal value =
            int64_t(int32_t(ApOffload::backend->result()));
        xc->setRegOperand(this, 0, value);
        if (traceData)
            traceData->setData(intRegClass, value);
    }
    return NoFault;
}

std::string
ApOffloadInst::generateDisassembly(Addr pc,
    const loader::SymbolTable *symtab) const
{
    std::stringstream ss;
    ss << mnemonic;
    const char *separator = " ";
    if (_numDestRegs) {
        ss << separator << registerName(destRegIdx(0));
        separator = ", ";
    }
    for (int reg : regs) {
        if (reg >= 0) {
            ss << separator << registerName(intRegClass[reg]);
            separator = ", ";
        }
    }
    if (regs[1] < 0)
        ss << separator << int32_t(rec.b);
    return ss.str();
}

} // namespace RiscvISA
} // namespace gem5
