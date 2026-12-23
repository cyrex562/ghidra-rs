
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

f64 drand48(void)

{
  ulonglong uVar1;
  longlong lVar2;
  int iVar3;
  
  iVar3 = DAT_000a4014 * c_stdlib_drand48_lcg_1;
  uVar1 = (ulonglong)DAT_000a4014;
  lVar2 = (longlong)(int)DAT_000a4014;
  DAT_000a4014 = (int)(lVar2 * (int)DAT_000a3a9c) + DAT_000a3aa4;
  c_stdlib_drand48_lcg_0 =
       (int)(uVar1 * DAT_000a3a9c >> 0x20) + iVar3 + c_stdlib_drand48_lcg_0 * DAT_000a3a9c +
       c_stdlib_drand48_lcg_2 + (uint)CARRY8(lVar2 * (int)DAT_000a3a9c,(ulonglong)DAT_000a3aa4) &
       0xffff;
  return 1.390671164885857e-309;
}

