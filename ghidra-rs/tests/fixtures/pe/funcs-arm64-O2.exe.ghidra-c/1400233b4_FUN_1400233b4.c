
ulonglong FUN_1400233b4(ulonglong param_1,ulonglong param_2,ulonglong *param_3)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  ulonglong uVar9;
  uint uVar10;
  longlong lVar11;
  uint uVar12;
  uint uVar13;
  
  if (param_1 < param_2) {
    if (param_3 != (ulonglong *)0x0) {
      *param_3 = param_1;
    }
    return 0;
  }
  uVar5 = (uint)(param_1 >> 0x20);
  uVar2 = (uint)param_1;
  uVar3 = (uint)param_2;
  if (param_2 >> 0x20 != 0) {
    iVar7 = (int)(param_2 >> 0x20);
    uVar10 = (uint)LZCOUNT(iVar7);
    if (uVar10 == 0) {
      if (param_3 == (ulonglong *)0x0) {
        return 1;
      }
      *param_3 = param_1 - param_2;
      return 1;
    }
    uVar6 = -uVar10;
    uVar13 = uVar5 >> (ulonglong)(uVar6 & 0x1f);
    uVar8 = uVar3 >> (ulonglong)(uVar6 & 0x1f) | iVar7 << (ulonglong)(uVar10 & 0x1f);
    uVar6 = uVar2 >> (ulonglong)(uVar6 & 0x1f) | uVar5 << (ulonglong)(uVar10 & 0x1f);
    uVar12 = (uint)LZCOUNT(uVar8);
    uVar10 = uVar12 & 0x1f;
    if ((LZCOUNT(uVar8) & 0x1fU) != 0) {
      uVar8 = uVar8 << (ulonglong)uVar10;
      uVar12 = uVar6 >> (ulonglong)(-uVar12 & 0x1f);
      uVar6 = uVar6 << (ulonglong)uVar10;
      uVar13 = uVar13 << (ulonglong)uVar10 | uVar12;
    }
    uVar10 = uVar8 >> 0x10;
    uVar12 = 0;
    if (uVar10 != 0) {
      uVar12 = uVar13 / uVar10;
    }
    uVar4 = uVar13 - uVar12 * uVar10;
    do {
      if ((uVar12 >> 0x10 == 0) && (uVar12 * (uVar8 & 0xffff) <= (uVar6 >> 0x10 | uVar4 << 0x10)))
      break;
      uVar4 = uVar4 + uVar10;
      uVar12 = uVar12 - 1;
    } while (uVar4 >> 0x10 == 0);
    uVar13 = (uVar6 >> 0x10 | uVar13 << 0x10) - uVar12 * uVar8;
    uVar4 = 0;
    if (uVar10 != 0) {
      uVar4 = uVar13 / uVar10;
    }
    uVar13 = uVar13 - uVar4 * uVar10;
    do {
      if ((uVar4 >> 0x10 == 0) && (uVar4 * (uVar8 & 0xffff) <= (uVar6 & 0xffff | uVar13 << 0x10)))
      break;
      uVar13 = uVar13 + uVar10;
      uVar4 = uVar4 - 1;
    } while (uVar13 < 0x10000);
    uVar4 = uVar4 + uVar12 * 0x10000;
    uVar9 = (param_2 & 0xffffffff) * (ulonglong)uVar4;
    lVar11 = (param_2 >> 0x20) * (ulonglong)uVar4;
    uVar13 = (uint)(uVar9 >> 0x20);
    uVar6 = (uint)lVar11;
    uVar10 = uVar6 + uVar13;
    uVar8 = (uint)uVar9;
    if (((int)((ulonglong)lVar11 >> 0x20) != -(uint)CARRY4(uVar6,uVar13) || uVar5 < uVar10) ||
       ((uVar10 == uVar5 && (uVar2 < uVar8)))) {
      uVar9 = (ulonglong)(uVar8 - uVar3);
      uVar4 = uVar4 - 1;
      uVar10 = (-iVar7 - (uint)(uVar8 < uVar3)) + uVar10;
    }
    if (param_3 != (ulonglong *)0x0) {
      *param_3 = CONCAT44(uVar5 - (uVar10 + (uVar2 < (uint)uVar9)),uVar2 - (uint)uVar9);
    }
    return (ulonglong)uVar4;
  }
  if (uVar5 < uVar3) {
    uVar8 = (uint)LZCOUNT(uVar3);
    bVar1 = uVar8 == 0;
    uVar10 = uVar3 << (ulonglong)(uVar8 & 0x1f);
    if (bVar1) {
      uVar10 = uVar3;
    }
    uVar6 = uVar10 >> 0x10;
    uVar3 = uVar2 >> (ulonglong)(-uVar8 & 0x1f) | uVar5 << (ulonglong)(uVar8 & 0x1f);
    if (bVar1) {
      uVar3 = uVar5;
    }
    uVar5 = 0;
    if (uVar6 != 0) {
      uVar5 = uVar3 / uVar6;
    }
    uVar13 = uVar2 << (ulonglong)(uVar8 & 0x1f);
    if (bVar1) {
      uVar13 = uVar2;
    }
    uVar2 = uVar3 - uVar5 * uVar6;
    do {
      if ((uVar5 >> 0x10 == 0) && (uVar5 * (uVar10 & 0xffff) <= (uVar13 >> 0x10 | uVar2 << 0x10)))
      break;
      uVar2 = uVar2 + uVar6;
      uVar5 = uVar5 - 1;
    } while (uVar2 >> 0x10 == 0);
    uVar3 = (uVar13 >> 0x10 | uVar3 << 0x10) - uVar5 * uVar10;
    uVar12 = 0;
    if (uVar6 != 0) {
      uVar12 = uVar3 / uVar6;
    }
    uVar2 = uVar3 - uVar12 * uVar6;
    do {
      if ((uVar12 >> 0x10 == 0) && (uVar12 * (uVar10 & 0xffff) <= (uVar13 & 0xffff | uVar2 << 0x10))
         ) break;
      uVar2 = uVar2 + uVar6;
      uVar12 = uVar12 - 1;
    } while (uVar2 < 0x10000);
    uVar2 = uVar12 + uVar5 * 0x10000;
    uVar3 = (uVar13 & 0xffff | uVar3 * 0x10000) - uVar12 * uVar10 >> (ulonglong)(uVar8 & 0x1f);
    uVar9 = 0;
  }
  else {
    uVar10 = 0;
    if (uVar3 != 0) {
      uVar10 = uVar5 / uVar3;
    }
    uVar5 = uVar5 - uVar10 * uVar3;
    uVar6 = (uint)LZCOUNT(uVar3);
    bVar1 = uVar6 == 0;
    uVar8 = uVar3 << (ulonglong)(uVar6 & 0x1f);
    if (bVar1) {
      uVar8 = uVar3;
    }
    uVar13 = uVar8 >> 0x10;
    uVar3 = uVar5 << (ulonglong)(uVar6 & 0x1f) | uVar2 >> (ulonglong)(-uVar6 & 0x1f);
    if (bVar1) {
      uVar3 = uVar5;
    }
    uVar5 = 0;
    if (uVar13 != 0) {
      uVar5 = uVar3 / uVar13;
    }
    uVar12 = uVar2 << (ulonglong)(uVar6 & 0x1f);
    if (bVar1) {
      uVar12 = uVar2;
    }
    uVar2 = uVar3 - uVar5 * uVar13;
    do {
      if ((uVar5 >> 0x10 == 0) && (uVar5 * (uVar8 & 0xffff) <= (uVar12 >> 0x10 | uVar2 << 0x10)))
      break;
      uVar2 = uVar2 + uVar13;
      uVar5 = uVar5 - 1;
    } while (uVar2 >> 0x10 == 0);
    uVar3 = (uVar12 >> 0x10 | uVar3 << 0x10) - uVar5 * uVar8;
    uVar2 = 0;
    if (uVar13 != 0) {
      uVar2 = uVar3 / uVar13;
    }
    uVar4 = uVar3 - uVar2 * uVar13;
    do {
      if ((uVar2 >> 0x10 == 0) && (uVar2 * (uVar8 & 0xffff) <= (uVar12 & 0xffff | uVar4 << 0x10)))
      break;
      uVar4 = uVar4 + uVar13;
      uVar2 = uVar2 - 1;
    } while (uVar4 < 0x10000);
    uVar9 = (ulonglong)uVar10 << 0x20;
    uVar3 = (uVar12 & 0xffff | uVar3 * 0x10000) - uVar2 * uVar8 >> (ulonglong)(uVar6 & 0x1f);
    uVar2 = uVar2 + uVar5 * 0x10000;
  }
  if (param_3 != (ulonglong *)0x0) {
    *param_3 = (ulonglong)uVar3;
  }
  return uVar9 | uVar2;
}

