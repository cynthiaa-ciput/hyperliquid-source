import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_signing_digest_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute cmpxchg8b/16b (0F C7 /1) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_cmpxchg8b(self):
        ins=self.dec(bytes([0x0F,0xC7,0x0E])); self.assertEqual(ins.op,"cmpxchg8b"); self.assertEqual(ins.size,3)
        m=self.machine(); m.regs[6]=0x5000
        m.memory.write(0x5000,8,0x2222222211111111)
        m.regs[2]=0x22222222; m.regs[0]=0x11111111; m.regs[1]=0x44444444; m.regs[3]=0x33333333
        self.assertEqual(m.step(ins),ins.next); self.assertTrue(m.zf)
        self.assertEqual(m.memory.read(0x5000,8),0x4444444433333333)
        m.regs[0]=0; m.regs[2]=0; m.step(ins); self.assertFalse(m.zf)
        self.assertEqual((m.regs[2],m.regs[0]),(0x44444444,0x33333333))
        wide=self.dec(bytes([0x48,0x0F,0xC7,0x0E])); self.assertEqual(wide.width,16)
        m.memory.write(0x5000,16,0x22222222222222221111111111111111)
        m.regs[2]=0x2222222222222222; m.regs[0]=0x1111111111111111
        m.regs[1]=0x4444444444444444; m.regs[3]=0x3333333333333333
        m.step(wide); self.assertTrue(m.zf)
        self.assertEqual(m.memory.read(0x5000,16),0x44444444444444443333333333333333)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
