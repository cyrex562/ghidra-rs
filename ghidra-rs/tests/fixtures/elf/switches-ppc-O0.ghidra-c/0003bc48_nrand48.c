
c_long nrand48(c_ushort (*xsubi) [3])

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
                    /* Unresolved local var: u48 xi@[???]
                       Unresolved local var: Random.lcg.Wrapping(u48) separate_lcg@[???]
                       Unresolved local var: u48 next_xi@[???] */
  uVar1 = CONCAT22((*xsubi)[1],(*xsubi)[0]);
  uVar2 = (longlong)(int)uVar1 * (longlong)(int)DAT_000a3a9c + (ulonglong)DAT_000a3aa4;
  uVar3 = ((ulonglong)uVar1 * (ulonglong)DAT_000a3a9c >> 0x20) +
          (longlong)(int)uVar1 * (longlong)c_stdlib_drand48_lcg_1 +
          (longlong)(int)(uint)(*xsubi)[2] * (longlong)(int)DAT_000a3a9c +
          (ulonglong)c_stdlib_drand48_lcg_2 +
          (ulonglong)
          CARRY8((longlong)(int)uVar1 * (longlong)(int)DAT_000a3a9c,(ulonglong)DAT_000a3aa4);
  (*xsubi)[0] = (c_ushort)uVar2;
  (*xsubi)[1] = (c_ushort)(uVar2 >> 0x10);
  (*xsubi)[2] = (c_ushort)uVar3;
  return (uint)((uVar3 & 0xffffffff) << 0xf) & 0x7fff8000 | (uint)((uVar2 & 0xffffffff) >> 0x11);
}

