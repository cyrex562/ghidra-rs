
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

f64 drand48(void)

{
  ulonglong uVar1;
  longlong lVar2;
  int iVar3;
  
  iVar3 = DAT_000a5394 * c_stdlib_drand48_lcg_1;
  uVar1 = (ulonglong)DAT_000a5394;
  lVar2 = (longlong)(int)DAT_000a5394;
  DAT_000a5394 = (int)(lVar2 * (int)DAT_000a4e24) + DAT_000a4e2c;
  c_stdlib_drand48_lcg_0 =
       (int)(uVar1 * DAT_000a4e24 >> 0x20) + iVar3 + c_stdlib_drand48_lcg_0 * DAT_000a4e24 +
       c_stdlib_drand48_lcg_2 + (uint)CARRY8(lVar2 * (int)DAT_000a4e24,(ulonglong)DAT_000a4e2c) &
       0xffff;
  return 1.39067116491052e-309;
}

