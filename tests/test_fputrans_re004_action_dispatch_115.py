import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re004_action_dispatch_115 as target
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
    """decode and execute f2xm1/fyl2x/fptan/fpatan/fxtract/fprem1/fprem/fyl2xp1/fsqrt/fsincos/frndint/fscale/fsin/fcos (D9 F0-FF) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_fputrans(self):
        import math
        m=self.machine(); m.st=[0.0]
        ins=self.dec(bytes([0xD9,0xFE])); self.assertEqual(ins.op,"fsin")
        self.assertEqual(m.step(ins),ins.next); self.assertEqual(m.st[0],0.0)
        m.st=[9.0]
        ins=self.dec(bytes([0xD9,0xFA])); self.assertEqual(ins.op,"fsqrt"); m.step(ins)
        self.assertEqual(m.st[0],3.0)
        m.st=[8.0,2.0]
        ins=self.dec(bytes([0xD9,0xF1])); self.assertEqual(ins.op,"fyl2x"); m.step(ins)
        self.assertEqual(m.st,[6.0])
        m.st=[1.0]
        ins=self.dec(bytes([0xD9,0xF0])); self.assertEqual(ins.op,"f2xm1"); m.step(ins)
        self.assertEqual(m.st[0],1.0)
        m.st=[0.0]
        ins=self.dec(bytes([0xD9,0xFB])); self.assertEqual(ins.op,"fsincos"); m.step(ins)
        self.assertEqual(m.st,[1.0,0.0])
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
