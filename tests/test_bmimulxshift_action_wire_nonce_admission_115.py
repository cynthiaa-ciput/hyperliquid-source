import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_nonce_admission_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def bytes_at(self, addr, count):
        return bytes(self.data.get(addr+i,0) for i in range(count))
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute mulx/sarx/shlx/shrx/rorx (VEX 0F38 F6/F7, 0F3A F0) (Intel SDM Vol. 2). This decoder knew none of it."""
    def dec(self, code):
        data=bytes(code)+b"\x90"*16
        return target.decode(lambda va,n: data[:n], 0x1000)
    def machine(self):
        m=object.__new__(target.Machine)
        m.regs=[0]*16; m.memory=Mem(); m.xmm=[0]*16
        m.cf=m.zf=m.sf=m.of=m.pf=m.af=False; m.intercepts={}; m.if_=True; m.df=False
        m.push=lambda v,width=8: (m.regs.__setitem__(4,(m.regs[4]-width)&((1<<64)-1)), m.memory.write(m.regs[4],width,v))
        def _pop(width=8):
            v=m.memory.read(m.regs[4],width); m.regs[4]=(m.regs[4]+width)&((1<<64)-1); return v
        m.pop=_pop
        return m
    def test_bmimulxshift(self):
        m=self.machine()
        m.regs[2]=0xFFFFFFFF; m.regs[3]=2
        # mulx: vvvv inverted -> low dest rcx(1): vex2 = W0 vvvv=1110 L0 pp=11 = 0x73
        ins=self.dec(bytes([0xC4,0xE2,0x73,0xF6,0xC3])); self.assertEqual(ins.op,"mulx")
        self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(m.regs[0],1); self.assertEqual(m.regs[1],0xFFFFFFFE)
        m.regs[1]=4; m.regs[3]=0x80000000
        ins=self.dec(bytes([0xC4,0xE2,0x72,0xF7,0xC3])); self.assertEqual(ins.op,"sarx"); m.step(ins)
        self.assertEqual(m.regs[0],0xF8000000)
        m.regs[3]=1
        ins=self.dec(bytes([0xC4,0xE2,0x71,0xF7,0xC3])); self.assertEqual(ins.op,"shlx"); m.step(ins)
        self.assertEqual(m.regs[0],16)
        m.regs[3]=0x11
        ins=self.dec(bytes([0xC4,0xE3,0x7B,0xF0,0xC3,0x04])); self.assertEqual(ins.op,"rorx"); m.step(ins)
        self.assertEqual(m.regs[0],0x10000001)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
