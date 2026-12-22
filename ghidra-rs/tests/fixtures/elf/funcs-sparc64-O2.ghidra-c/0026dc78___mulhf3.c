
/* WARNING: Removing unreachable block (ram,0x0026deec) */
/* WARNING: Removing unreachable block (ram,0x0026dc78) */
/* WARNING: Removing unreachable block (ram,0x0026dea0) */
/* WARNING: Removing unreachable block (ram,0x0026ddfc) */
/* WARNING: Removing unreachable block (ram,0x0026dd98) */
/* WARNING: Removing unreachable block (ram,0x0026ddbc) */
/* WARNING: Removing unreachable block (ram,0x0026dd5c) */

ulonglong __mulhf3(ulonglong param_1,ulonglong param_2)

{
  int iVar1;
  byte bVar2;
  ulonglong uVar3;
  longlong lVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  uint uVar8;
  ulonglong uVar9;
  longlong lVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  
  uVar9 = (param_1 & 0xffffffff) >> 10 & 0x1f;
  uVar11 = (param_2 & 0xffffffff) >> 10 & 0x1f;
  uVar5 = (param_2 ^ param_1) & 0xffff8000;
  uVar12 = param_1 & 0x3ff;
  uVar3 = param_2 & 0x3ff;
  if (((int)uVar9 - 0x1fU < 0xffffffe2) || ((int)uVar11 - 0x1fU < 0xffffffe2)) {
    uVar8 = (uint)param_1 & 0x7fff;
    if (0x7c00 < uVar8) {
      return param_1 | 0x200;
    }
    uVar7 = (uint)param_2 & 0x7fff;
    if (0x7c00 < uVar7) {
      return param_2 | 0x200;
    }
    uVar6 = param_2;
    if ((uVar8 == 0x7c00) || (uVar6 = param_1, uVar7 == 0x7c00)) {
      if ((uVar6 & 0x7fff) == 0) {
        return 0x7e00;
      }
      return uVar5 | 0x7c00;
    }
    if ((param_1 & 0x7fff) == 0) {
      return uVar5;
    }
    if ((param_2 & 0x7fff) == 0) {
      return uVar5;
    }
    if (uVar8 < 0x400) {
      if ((int)uVar12 == 0) {
        lVar4 = 0x10;
      }
      else {
        lVar4 = 0;
        __clzdi2();
      }
      uVar6 = lVar4 + 0x1bU & 0x1f;
      uVar12 = uVar12 << (sbyte)uVar6;
      lVar4 = 1 - uVar6;
    }
    else {
      lVar4 = 0;
    }
    if (uVar7 < 0x400) {
      if ((int)uVar3 == 0) {
        lVar10 = 0x10;
      }
      else {
        lVar10 = 0;
        __clzdi2();
      }
      uVar6 = lVar10 + 0x1bU & 0x1f;
      uVar3 = uVar3 << (sbyte)uVar6;
      lVar4 = (lVar4 - uVar6) + 1;
    }
  }
  else {
    lVar4 = 0;
  }
  uVar3 = ((uVar3 & 0x7ff) << 5 | 0x8000) * (uVar12 & 0xffffffff0000ffff | 0x400);
  uVar12 = (uVar3 & 0xffffffff) >> 0x10;
  lVar4 = uVar11 + uVar9 + lVar4;
  lVar10 = lVar4 + -0xf;
  if ((uVar3 & 0x4000000) == 0) {
    uVar12 = uVar12 << 1 | (uVar3 & 0xffffffff) >> 0xf & 1;
    iVar1 = (int)lVar10;
    uVar3 = uVar3 * 2;
  }
  else {
    lVar10 = lVar4 + -0xe;
    iVar1 = (int)lVar10;
  }
  if (0x1e < iVar1) {
    return uVar5 | 0x7c00;
  }
  if ((int)lVar10 < 1) {
    if (0xf < (uint)(1 - lVar10)) {
      return uVar5;
    }
    bVar2 = (byte)(1 - lVar10);
    uVar9 = (uVar12 & 0xffff) >> (bVar2 & 0x1f);
    uVar3 = uVar12 << (-bVar2 & 0xf) | (uVar3 & 0xffff) >> (bVar2 & 0x1f) |
            (ulonglong)((uVar3 << (-bVar2 & 0xf) & 0xffff) != 0);
  }
  else {
    uVar9 = lVar10 << 10 | uVar12 & 0x3ff;
  }
  uVar8 = (uint)uVar3 & 0xffff;
  uVar9 = uVar9 + (0x8000 < uVar8);
  return (uVar8 == 0x8000 & uVar9) + uVar9 | uVar5;
}

