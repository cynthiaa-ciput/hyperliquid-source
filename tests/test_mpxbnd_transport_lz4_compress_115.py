import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import transport_lz4_compress_115 as target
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
    """decode and execute bndmk/bndmov/bndcl/bndcu/bndcn/bndldx/bndstx (0F 1A/1B) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_mpxbnd(self):
        m=self.machine(); m.bnd=[(0,(1<<64)-1)]*4
        m.regs[3]=0x2000; m.regs[1]=0x100
        ins=self.dec(bytes([0xF3,0x0F,0x1B,0x03])); self.assertEqual(ins.op,"bndmk")
        self.assertEqual(m.step(ins),ins.next); self.assertEqual(m.bnd[0],(0x2000,0x2100))
        ins=self.dec(bytes([0x66,0x0F,0x1B,0x03])); self.assertEqual(ins.op,"bndmovstore"); m.step(ins)
        self.assertEqual(m.memory.read(0x2000,8),0x2000)
        self.assertEqual(m.memory.read(0x2008,8),0x2100)
        m.bnd[1]=(0,0)
        ins=self.dec(bytes([0x66,0x0F,0x1A,0x0B])); self.assertEqual(ins.op,"bndmov"); m.step(ins)
        self.assertEqual(m.bnd[1],(0x2000,0x2100))
        m.regs[3]=0x2050
        ins=self.dec(bytes([0xF3,0x0F,0x1A,0xC3])); self.assertEqual(ins.op,"bndcl"); m.step(ins)
        ins=self.dec(bytes([0xF2,0x0F,0x1A,0xC3])); self.assertEqual(ins.op,"bndcu"); m.step(ins)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
