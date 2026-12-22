
/* WARNING: Removing unreachable block (ram,0x0027a590) */
/* WARNING: Removing unreachable block (ram,0x0027a634) */
/* WARNING: Removing unreachable block (ram,0x0027a5f0) */

ulonglong __fixhfti(ulonglong param_1)

{
  ulonglong uVar1;
  int iVar3;
  ulonglong uVar2;
  ulonglong uVar4;
  ulonglong uVar5;
  uint uVar6;
  
  uVar4 = (param_1 & 0xfc00) >> 10;
  uVar5 = uVar4 & 0x1f;
  uVar6 = (uint)uVar5;
  uVar2 = 0;
  if (0xe < uVar6) {
    iVar3 = (int)(param_1 << 0x10);
    if (uVar6 == 0x1f) {
      return (longlong)(iVar3 >> 0x1f) ^ 0x7fffffffffffffff;
    }
    uVar2 = param_1 & 0x3ff | 0x400;
    if (uVar6 < 0x19) {
      uVar1 = 0;
      uVar2 = uVar2 >> (9U - (char)uVar4 & 0xf) & 0xffffffff;
    }
    else {
      uVar1 = 0;
      __ashlti3(0,uVar2,uVar5 + 0x67 & 0x7f);
    }
    uVar2 = -(uVar1 + (uVar2 != 0));
    if (-1 < iVar3 >> 0x10) {
      uVar2 = uVar1;
    }
  }
  return uVar2;
}

