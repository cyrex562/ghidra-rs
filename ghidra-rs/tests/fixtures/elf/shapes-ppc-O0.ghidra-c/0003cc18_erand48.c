
f64 erand48(c_ushort (*xsubi) [3])

{
  uint uVar1;
  longlong lVar2;
  longlong lVar3;
  
                    /* Unresolved local var: u48 xi@[???]
                       Unresolved local var: Random.lcg.Wrapping(u48) separate_lcg@[???]
                       Unresolved local var: u48 next_xi@[???] */
  uVar1 = CONCAT22((*xsubi)[1],(*xsubi)[0]);
  lVar3 = (longlong)(int)uVar1 * (longlong)(int)DAT_000a4e24 + (ulonglong)DAT_000a4e2c;
  lVar2 = ((ulonglong)uVar1 * (ulonglong)DAT_000a4e24 >> 0x20) +
          (longlong)(int)uVar1 * (longlong)c_stdlib_drand48_lcg_1 +
          (longlong)(int)(uint)(*xsubi)[2] * (longlong)(int)DAT_000a4e24 +
          (ulonglong)c_stdlib_drand48_lcg_2 +
          (ulonglong)
          CARRY8((longlong)(int)uVar1 * (longlong)(int)DAT_000a4e24,(ulonglong)DAT_000a4e2c);
  (*xsubi)[0] = (c_ushort)lVar3;
  (*xsubi)[1] = (c_ushort)((ulonglong)lVar3 >> 0x10);
  (*xsubi)[2] = (c_ushort)lVar2;
  return (f64)CONCAT44(0x10000,(int)lVar2);
}

