"""Optional fixture generation only. All seed and test material is public."""
from cryptography.hazmat.primitives.asymmetric import mlkem
from pathlib import Path
with Path(__file__).with_name('mlkem.bin').open('wb') as f:
    for n in (768,1024):
        sk=getattr(mlkem,f'MLKEM{n}PrivateKey').from_seed_bytes(bytes(range(64)))
        pk=sk.public_key()
        key,ct=pk.encapsulate()
        assert sk.decapsulate(ct)==key
        f.write(pk.public_bytes_raw()+ct+key)

# Independent Figure 2 encoding for the project's profile.
from hashlib import shake_256, sha256
sk=mlkem.MLKEM768PrivateKey.from_seed_bytes(bytes(range(64)))
pk=sk.public_key().public_bytes_raw()
rho=pk[-32:]
ss,ct=sk.public_key().encapsulate()
sid=bytes(range(32))
ctx=sid+b'CT'+bytes(32)+sha256(b'123456').digest()
r=bytes(range(96))
def h(i,data,n):
    return shake_256(b'TEMPO-768-v1'+bytes([i])+ctx+data).digest(n)
m=h(1,rho+r,768*40)
t=int.from_bytes(pk[:-32],'little')
v=sum(((((t>>(12*j))&4095)+int.from_bytes(m[j*40:j*40+40],'big'))%3329)<<(12*j) for j in range(768)).to_bytes(1152,'little')
u=bytes(x^y for x,y in zip(r,h(2,rho+v,96)))
apk=u+v+rho
data=pk+apk+ct+ss
Path(__file__).with_name('tempo.bin').write_bytes(sid+apk+ct+h(3,data,64)+h(4,data,32))
