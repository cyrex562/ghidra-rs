
/* WARNING: Removing unreachable block (ram,0x0046e9f8) */
/* WARNING: Removing unreachable block (ram,0x0046ea80) */
/* WARNING: Removing unreachable block (ram,0x0046ea8c) */

ulonglong __powidf2(undefined8 param_1,ulonglong param_2)

{
  int iVar1;
  ulonglong uVar2;
  
  uVar2 = param_2 + 1;
  if (2 < (uint)uVar2) {
    uVar2 = param_2;
    do {
      iVar1 = (int)uVar2 + (int)((uVar2 & 0xffffffff) >> 0x1f) >> 1;
      uVar2 = (ulonglong)iVar1;
    } while (2 < iVar1 + 1U);
  }
  if ((uint)param_2 < 0x80000000) {
    return uVar2;
  }
  return uVar2;
}

