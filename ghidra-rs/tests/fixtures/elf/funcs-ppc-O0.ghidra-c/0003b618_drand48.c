
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

f64 drand48(void)

{
  ulonglong uVar1;
  longlong lVar2;
  int iVar3;
  
  iVar3 = DAT_000a3a94 * c_stdlib_drand48_lcg_1;
  uVar1 = (ulonglong)DAT_000a3a94;
  lVar2 = (longlong)(int)DAT_000a3a94;
  DAT_000a3a94 = (int)(lVar2 * (int)DAT_000a34fc) + DAT_000a3504;
  c_stdlib_drand48_lcg_0 =
       (int)(uVar1 * DAT_000a34fc >> 0x20) + iVar3 + c_stdlib_drand48_lcg_0 * DAT_000a34fc +
       c_stdlib_drand48_lcg_2 + (uint)CARRY8(lVar2 * (int)DAT_000a34fc,(ulonglong)DAT_000a3504) &
       0xffff;
  return 1.3906711648789e-309;
}

