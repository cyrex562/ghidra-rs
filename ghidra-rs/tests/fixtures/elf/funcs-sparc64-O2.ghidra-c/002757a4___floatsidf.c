
/* WARNING: Removing unreachable block (ram,0x002757a4) */
/* WARNING: Removing unreachable block (ram,0x002757e4) */
/* WARNING: Removing unreachable block (ram,0x0027584c) */

ulonglong __floatsidf(ulonglong param_1)

{
  int iVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  iVar1 = (int)param_1;
  if (iVar1 == 0) {
    fzerod();
    return param_1;
  }
  uVar3 = 0;
  if (iVar1 < 0) {
    uVar3 = 0x8000000000000000;
  }
  uVar2 = 0;
  __clzdi2();
  return ((uVar2 ^ 0x1f) << 0x34) +
         (((param_1 ^ (longlong)(iVar1 >> 0x1f)) - (longlong)(iVar1 >> 0x1f) & 0xffffffff) <<
          (0x34U - (char)(uVar2 ^ 0x1f) & 0x3f) ^ 0x10000000000000) + 0x3ff0000000000000 | uVar3;
}

