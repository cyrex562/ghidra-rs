
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

c_long mrand48(void)

{
  ulonglong uVar1;
  longlong lVar2;
  
  lVar2 = (longlong)(int)DAT_000a4014 * (longlong)(int)DAT_000a3a9c + (ulonglong)DAT_000a3aa4;
  uVar1 = ((ulonglong)DAT_000a4014 * (ulonglong)DAT_000a3a9c >> 0x20) +
          (longlong)(int)DAT_000a4014 * (longlong)c_stdlib_drand48_lcg_1 +
          (longlong)(int)c_stdlib_drand48_lcg_0 * (longlong)(int)DAT_000a3a9c +
          (ulonglong)c_stdlib_drand48_lcg_2 +
          (ulonglong)
          CARRY8((longlong)(int)DAT_000a4014 * (longlong)(int)DAT_000a3a9c,(ulonglong)DAT_000a3aa4);
  DAT_000a4014 = (int)lVar2;
  c_stdlib_drand48_lcg_0 = (uint)uVar1 & 0xffff;
  return (uint)((uVar1 & 0xffffffff) << 0x10) | (uint)((ulonglong)lVar2 >> 0x10) & 0xffff;
}

