import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node_runtime_clap_arg_display_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute btr (0F B3) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_btr(self):
        ins=self.dec(bytes([0x0F,0xB3,0xC3])); self.assertEqual(ins.op,"btrbit"); self.assertEqual(ins.size,3)
        m=self.machine(); m.regs[3]=0b1110; m.regs[0]=2
        self.assertEqual(m.step(ins),ins.next); self.assertTrue(m.cf); self.assertEqual(m.regs[3],0b1010)
        m.step(ins); self.assertFalse(m.cf); self.assertEqual(m.regs[3],0b1010)
        mem=self.dec(bytes([0x0F,0xB3,0x03])); m.regs[3]=0x5000; m.regs[0]=13; m.memory.write(0x5001,1,0xFF)
        m.step(mem); self.assertTrue(m.cf); self.assertEqual(m.memory.read(0x5001,1),0xDF)
        wide=self.dec(bytes([0x48,0x0F,0xB3,0xC3])); self.assertEqual(wide.width,8)
        m.regs[3]=(1<<40)|1; m.regs[0]=40; m.step(wide); self.assertTrue(m.cf); self.assertEqual(m.regs[3],1)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
