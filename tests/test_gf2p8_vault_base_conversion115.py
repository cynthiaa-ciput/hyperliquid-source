import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import vault_base_conversion115 as target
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
    """decode and execute gf2p8mulb/gf2p8affineqb/gf2p8affineinvqb (66 0F 38 CF, 66 0F 3A CF/CE) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_gf2p8(self):
        m=self.machine(); m.xmm=[0]*16
        m.xmm[0]=0x57; m.xmm[1]=0x83
        ins=self.dec(bytes([0x66,0x0F,0x38,0xCF,0xC1])); self.assertEqual(ins.op,"gf2p8mulb")
        self.assertEqual(m.step(ins),ins.next); self.assertEqual(m.xmm[0]&0xFF,0xC1)
        identity=sum(1<<(8*i+i) for i in range(8))
        m.xmm[0]=0xAB; m.xmm[1]=identity|(identity<<64)
        ins=self.dec(bytes([0x66,0x0F,0x3A,0xCF,0xC1,0x00]))
        self.assertEqual(ins.op,"gf2p8affineqb"); m.step(ins)
        self.assertEqual(m.xmm[0]&0xFF,0xAB)
        m.xmm[0]=0x53; m.xmm[1]=identity|(identity<<64)
        ins=self.dec(bytes([0x66,0x0F,0x3A,0xCE,0xC1,0x00]))
        self.assertEqual(ins.op,"gf2p8affineinvqb"); m.step(ins)
        self.assertEqual(m.xmm[0]&0xFF,0xCA)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
