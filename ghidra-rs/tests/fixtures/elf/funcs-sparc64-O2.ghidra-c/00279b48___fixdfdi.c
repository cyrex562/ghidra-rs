
/* WARNING: Removing unreachable block (ram,0x00279b48) */
/* WARNING: Removing unreachable block (ram,0x00279c00) */
/* WARNING: Removing unreachable block (ram,0x00279b94) */

ulonglong __fixdfdi(ulonglong param_1)

{
  char cVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  
  uVar4 = (uint)(param_1 >> 0x34) & 0x7ff;
  uVar3 = 0;
  if (0x3fe < uVar4) {
    if (uVar4 - 0x43e < 0xffffffc1) {
      return (longlong)param_1 >> 0x3f ^ 0x7fffffffffffffff;
    }
    uVar2 = param_1 & 0xfffffffffffff | 0x10000000000000;
    cVar1 = (char)(param_1 >> 0x34);
    if (uVar4 < 0x433) {
      uVar2 = uVar2 >> (0x33U - cVar1 & 0x3f);
    }
    else {
      uVar2 = uVar2 << (cVar1 + 0xdU & 0x3f);
    }
    uVar3 = -uVar2;
    if (param_1 < 0x8000000000000000) {
      uVar3 = uVar2;
    }
  }
  return uVar3;
}

