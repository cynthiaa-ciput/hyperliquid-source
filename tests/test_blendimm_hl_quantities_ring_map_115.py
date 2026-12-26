import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_quantities_ring_map_115 as target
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
    """decode and execute blendps/blendpd/pblendw imm8 (66 0F 3A 0C/0D/0E) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_blendimm(self):
        m=self.machine(); m.xmm=[0]*16
        m.xmm[0]=0x44444444_33333333_22222222_11111111
        m.xmm[1]=0xAAAAAAAA_BBBBBBBB_CCCCCCCC_DDDDDDDD
        ins=self.dec(bytes([0x66,0x0F,0x3A,0x0C,0xC1,0b1010])); self.assertEqual(ins.op,"blendps"); self.assertEqual(ins.size,6)
        m.step(ins); self.assertEqual(m.xmm[0],0xAAAAAAAA_33333333_CCCCCCCC_11111111)
        ins=self.dec(bytes([0x66,0x0F,0x3A,0x0D,0xC1,0b01])); self.assertEqual(ins.op,"blendpd"); m.step(ins)
        self.assertEqual(m.xmm[0]>>64,0xAAAAAAAA_33333333)
        self.assertEqual(m.xmm[0]&((1<<64)-1),0xCCCCCCCC_DDDDDDDD)
        m.xmm[0]=0x1111; m.xmm[1]=0x2222
        ins=self.dec(bytes([0x66,0x0F,0x3A,0x0E,0xC1,0x01])); self.assertEqual(ins.op,"pblendw"); m.step(ins)
        self.assertEqual(m.xmm[0]&0xFFFF,0x2222)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
