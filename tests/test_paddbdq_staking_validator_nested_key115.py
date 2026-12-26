import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import staking_validator_nested_key115 as target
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
    """decode and execute paddb/paddd/paddq (66 0F FC/FE/D4) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_paddbdq(self):
        m=self.machine(); m.xmm=[0]*16
        m.xmm[0]=0x0102030405060708090A0B0C0D0E0F10; m.xmm[1]=0x10101010101010101010101010101010
        ins=self.dec(bytes([0x66,0x0F,0xFC,0xC1])); self.assertEqual(ins.op,"paddb"); self.assertEqual(ins.size,4)
        self.assertEqual(m.step(ins),ins.next); self.assertEqual(m.xmm[0],0x1112131415161718191A1B1C1D1E1F20)
        m.xmm[0]=(1<<32)-1; m.xmm[1]=1
        ins=self.dec(bytes([0x66,0x0F,0xFE,0xC1])); self.assertEqual(ins.op,"paddd"); m.step(ins)
        self.assertEqual(m.xmm[0],0)
        m.xmm[0]=(1<<64)-2; m.xmm[1]=5
        ins=self.dec(bytes([0x66,0x0F,0xD4,0xC1])); self.assertEqual(ins.op,"paddq"); m.step(ins)
        self.assertEqual(m.xmm[0],3)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
