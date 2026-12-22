
/* WARNING: Removing unreachable block (ram,0x0027d294) */
/* WARNING: Removing unreachable block (ram,0x0027d250) */
/* WARNING: Removing unreachable block (ram,0x0027d27c) */

ulonglong __umodsi3(ulonglong param_1,ulonglong param_2)

{
  byte bVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulonglong uVar4;
  uint uVar6;
  ulonglong uVar5;
  ulonglong uVar7;
  
  uVar7 = 0;
  if (((int)param_2 != 0) && ((int)param_1 != 0)) {
    lVar3 = 0x20;
    uVar4 = 0x20;
    if ((int)param_2 != 0) {
      uVar4 = 0;
      __clzdi2();
    }
    if ((int)param_1 != 0) {
      lVar3 = 0;
      __clzdi2();
    }
    uVar6 = (uint)(uVar4 - lVar3);
    uVar7 = 0;
    if ((uVar6 < 0x20) && (uVar7 = param_1, uVar6 != 0x1f)) {
      uVar7 = 0;
      bVar1 = (byte)(uVar4 - lVar3);
      uVar5 = param_1 << ((bVar1 ^ 0x1f) & 0x1f);
      uVar2 = (param_1 & 0xffffffff) >> (bVar1 + 1 & 0x1f);
      lVar3 = (uVar4 ^ 0xffffffffffffffff) + lVar3;
      do {
        uVar2 = uVar2 << 1 | (uVar5 & 0xffffffff) >> 0x1f;
        uVar5 = uVar7 | uVar5 << 1;
        uVar4 = param_2 + (uVar2 ^ 0xffffffffffffffff);
        lVar3 = lVar3 + 1;
        uVar7 = (uVar4 & 0xffffffff) >> 0x1f;
        uVar2 = uVar2 - ((longlong)((int)uVar4 >> 0x1f) & param_2);
      } while ((int)lVar3 != 0);
      uVar7 = uVar5 << 1 | uVar7;
    }
  }
  return param_1 - uVar7 * param_2 & 0xffffffff;
}

