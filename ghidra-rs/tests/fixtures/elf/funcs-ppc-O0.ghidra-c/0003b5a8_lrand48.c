
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

c_long lrand48(void)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar2 = (longlong)(int)DAT_000a3a94 * (longlong)(int)DAT_000a34fc + (ulonglong)DAT_000a3504;
  uVar1 = ((ulonglong)DAT_000a3a94 * (ulonglong)DAT_000a34fc >> 0x20) +
          (longlong)(int)DAT_000a3a94 * (longlong)c_stdlib_drand48_lcg_1 +
          (longlong)(int)c_stdlib_drand48_lcg_0 * (longlong)(int)DAT_000a34fc +
          (ulonglong)c_stdlib_drand48_lcg_2 +
          (ulonglong)
          CARRY8((longlong)(int)DAT_000a3a94 * (longlong)(int)DAT_000a34fc,(ulonglong)DAT_000a3504);
  DAT_000a3a94 = (int)uVar2;
  c_stdlib_drand48_lcg_0 = (uint)uVar1 & 0xffff;
  return (uint)((uVar1 & 0xffffffff) << 0xf) & 0x7fff8000 | (uint)((uVar2 & 0xffffffff) >> 0x11);
}

