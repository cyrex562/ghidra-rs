
/* WARNING: Removing unreachable block (ram,0x0027a668) */
/* WARNING: Removing unreachable block (ram,0x0027a6bc) */
/* WARNING: Removing unreachable block (ram,0x0027a708) */

ulonglong __fixhfdi(ulonglong param_1)

{
  ulonglong uVar1;
  int iVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  
  uVar3 = (param_1 & 0xfc00) >> 10;
  uVar4 = uVar3 & 0x1f;
  uVar5 = (uint)uVar4;
  uVar1 = 0;
  if (0xe < uVar5) {
    iVar2 = (int)(param_1 << 0x10);
    if (uVar5 != 0x1f) {
      uVar1 = param_1 & 0x3ff | 0x400;
      if (uVar5 < 0x19) {
        uVar1 = uVar1 >> (9U - (char)uVar3 & 0xf) & 0xffffffff;
      }
      else {
        uVar1 = uVar1 << ((char)uVar4 + 0x27U & 0x3f);
      }
      uVar3 = -uVar1;
      if ((uint)(iVar2 >> 0x10) < 0x80000000) {
        uVar3 = uVar1;
      }
      return uVar3;
    }
    uVar1 = (longlong)(iVar2 >> 0x1f) ^ 0x7fffffffffffffff;
  }
  return uVar1;
}

