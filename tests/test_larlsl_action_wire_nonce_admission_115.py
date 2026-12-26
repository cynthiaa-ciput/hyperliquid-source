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
    """decode and execute lar/lsl (0F 02/0F 03) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_larlsl(self):
        m=self.machine(); m.segdesc={0x23:(0x1000,0x0000FFFF,0x92)}; m.regs[3]=0x23
        ins=self.dec(bytes([0x0F,0x02,0xC3])); self.assertEqual(ins.op,"lar"); self.assertEqual(ins.size,3)
        self.assertEqual(m.step(ins),ins.next); self.assertTrue(m.zf); self.assertEqual(m.regs[0],0x9200)
        ins=self.dec(bytes([0x0F,0x03,0xC3])); self.assertEqual(ins.op,"lsl")
        m.step(ins); self.assertTrue(m.zf); self.assertEqual(m.regs[0],0x0000FFFF)
        m.regs[3]=0x99; m.regs[0]=0xDEAD; m.step(ins)
        self.assertFalse(m.zf); self.assertEqual(m.regs[0],0xDEAD)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
