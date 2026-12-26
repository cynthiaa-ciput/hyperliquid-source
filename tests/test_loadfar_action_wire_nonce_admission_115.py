import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_nonce_admission_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute lss/lfs/lgs (0F B2/0F B4/0F B5) (Intel SDM Vol. 2). This decoder knew none of it."""
    def dec(self, code):
        data=bytes(code)+b"\x90"*16
        return target.decode(lambda va,n: data[:n], 0x1000)
    def machine(self):
        m=object.__new__(target.Machine)
        m.regs=[0]*16; m.memory=Mem()
        m.cf=m.zf=m.sf=m.of=m.pf=m.af=False; m.intercepts={}; m.if_=True; m.df=False
        m.push=lambda v,width=8: (m.regs.__setitem__(4,(m.regs[4]-width)&((1<<64)-1)), m.memory.write(m.regs[4],width,v))
        def _pop(width=8):
            v=m.memory.read(m.regs[4],width); m.regs[4]=(m.regs[4]+width)&((1<<64)-1); return v
        m.pop=_pop
        return m
    def test_loadfar(self):
        m=self.machine(); m.regs[6]=0x5000
        m.memory.write(0x5000,6,0x1234<<32|0x89ABCDEF)
        ins=self.dec(bytes([0x0F,0xB4,0x0E])); self.assertEqual(ins.op,"loadfar"); self.assertEqual(ins.size,3)
        self.assertEqual(m.step(ins),ins.next); self.assertEqual(m.regs[1],0x89ABCDEF); self.assertEqual(m.fs,0x1234)
        m.memory.write(0x5000,6,0x5678<<32|0x01020304)
        ins=self.dec(bytes([0x0F,0xB5,0x16])); m.step(ins)
        self.assertEqual(m.regs[2],0x01020304); self.assertEqual(m.gs,0x5678)
        m.memory.write(0x5000,6,0x9ABC<<32|0x0BADF00D)
        ins=self.dec(bytes([0x0F,0xB2,0x1E])); m.step(ins)
        self.assertEqual(m.regs[3],0x0BADF00D); self.assertEqual(m.ss,0x9ABC)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
