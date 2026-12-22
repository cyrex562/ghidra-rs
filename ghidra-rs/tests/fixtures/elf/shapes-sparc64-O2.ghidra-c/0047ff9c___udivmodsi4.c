
/* WARNING: Removing unreachable block (ram,0x0047ffe0) */
/* WARNING: Removing unreachable block (ram,0x0047ff9c) */
/* WARNING: Removing unreachable block (ram,0x0047ffc8) */

ulonglong __udivmodsi4(ulonglong param_1,ulonglong param_2,int *param_3)

{
  int iVar1;
  int iVar2;
  byte bVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  longlong lVar6;
  ulonglong uVar7;
  uint uVar9;
  ulonglong uVar8;
  
  iVar1 = (int)param_2;
  iVar2 = (int)param_1;
  uVar4 = 0;
  if ((iVar1 != 0) && (iVar2 != 0)) {
    lVar6 = 0x20;
    uVar7 = 0x20;
    if (iVar1 != 0) {
      uVar7 = 0;
      __clzdi2();
    }
    if (iVar2 != 0) {
      lVar6 = 0;
      __clzdi2();
    }
    uVar9 = (uint)(uVar7 - lVar6);
    uVar4 = 0;
    if ((uVar9 < 0x20) && (uVar4 = param_1, uVar9 != 0x1f)) {
      uVar4 = 0;
      bVar3 = (byte)(uVar7 - lVar6);
      uVar8 = param_1 << ((bVar3 ^ 0x1f) & 0x1f);
      uVar5 = (param_1 & 0xffffffff) >> (bVar3 + 1 & 0x1f);
      lVar6 = (uVar7 ^ 0xffffffffffffffff) + lVar6;
      do {
        uVar5 = uVar5 << 1 | (uVar8 & 0xffffffff) >> 0x1f;
        uVar8 = uVar4 | uVar8 << 1;
        uVar7 = param_2 + (uVar5 ^ 0xffffffffffffffff);
        lVar6 = lVar6 + 1;
        uVar4 = (uVar7 & 0xffffffff) >> 0x1f;
        uVar5 = uVar5 - ((longlong)((int)uVar7 >> 0x1f) & param_2);
      } while ((int)lVar6 != 0);
      uVar4 = uVar8 << 1 | uVar4;
    }
  }
  *param_3 = iVar2 - (int)uVar4 * iVar1;
  return uVar4 & 0xffffffff;
}

