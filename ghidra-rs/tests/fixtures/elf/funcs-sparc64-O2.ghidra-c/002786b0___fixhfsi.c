
/* WARNING: Removing unreachable block (ram,0x002786b0) */
/* WARNING: Removing unreachable block (ram,0x002786f4) */
/* WARNING: Removing unreachable block (ram,0x0027873c) */

longlong __fixhfsi(ulonglong param_1)

{
  char cVar1;
  ulonglong uVar2;
  int iVar3;
  int iVar4;
  ulonglong uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  
  uVar5 = (param_1 & 0xfc00) >> 10;
  uVar6 = (uint)uVar5 & 0x1f;
  uVar7 = 0;
  if (0xe < uVar6) {
    iVar4 = (int)(param_1 << 0x10);
    if (uVar6 != 0x1f) {
      uVar2 = param_1 & 0x3ff | 0x400;
      cVar1 = (char)uVar5;
      if (uVar6 < 0x19) {
        iVar3 = (int)(uVar2 >> (9U - cVar1 & 0xf));
      }
      else {
        iVar3 = (int)(uVar2 << (cVar1 + 7U & 0x1f));
      }
      iVar8 = -iVar3;
      if ((uint)(iVar4 >> 0x10) < 0x80000000) {
        iVar8 = iVar3;
      }
      return (longlong)iVar8;
    }
    uVar7 = iVar4 >> 0x1f ^ 0x7fffffff;
  }
  return (longlong)(int)uVar7;
}

