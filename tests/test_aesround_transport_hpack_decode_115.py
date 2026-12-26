import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import transport_hpack_decode_115 as target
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
    """decode and execute aesenc/aesenclast/aesdec/aesdeclast/aesimc (66 0F 38 DC/DD/DE/DF/DB) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_aesround(self):
        m=self.machine(); m.xmm=[0]*16
        ins=self.dec(bytes([0x66,0x0F,0x38,0xDC,0xC1])); self.assertEqual(ins.op,"aesenc"); self.assertEqual(ins.size,5)
        self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(m.xmm[0],int.from_bytes(bytes([0x63]*16),"little"))
        m.xmm[0]=0; m.xmm[1]=int.from_bytes(bytes(range(16)),"little")
        ins=self.dec(bytes([0x66,0x0F,0x38,0xDD,0xC1])); self.assertEqual(ins.op,"aesenclast"); m.step(ins)
        self.assertEqual(m.xmm[0],int.from_bytes(bytes(b^0x63 for b in range(16)),"little"))
        m.xmm[0]=int.from_bytes(bytes([0x63]*16),"little"); m.xmm[1]=0
        ins=self.dec(bytes([0x66,0x0F,0x38,0xDF,0xC1])); self.assertEqual(ins.op,"aesdeclast"); m.step(ins)
        self.assertEqual(m.xmm[0],0)
        m.xmm[1]=int.from_bytes(bytes([1]+[0]*15),"little")
        ins=self.dec(bytes([0x66,0x0F,0x38,0xDB,0xC1])); self.assertEqual(ins.op,"aesimc"); m.step(ins)
        self.assertEqual(m.xmm[0]&0xFFFFFFFF,0x090D0B0E)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
