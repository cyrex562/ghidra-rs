
/* WARNING: Removing unreachable block (ram,0x00480464) */
/* WARNING: Removing unreachable block (ram,0x00480620) */
/* WARNING: Removing unreachable block (ram,0x00480400) */
/* WARNING: Removing unreachable block (ram,0x00480760) */
/* WARNING: Removing unreachable block (ram,0x00480430) */

ulonglong __udivmoddi4(ulonglong param_1,ulonglong param_2,ulonglong *param_3)

{
  ulonglong uVar1;
  uint uVar2;
  int iVar4;
  ulonglong uVar3;
  byte bVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  longlong lVar10;
  ulonglong uVar11;
  uint uVar12;
  ulonglong uVar13;
  byte bVar16;
  sbyte sVar17;
  longlong lVar14;
  uint uVar15;
  
  if (param_1 < param_2) {
    uVar11 = 0;
    if (param_3 != (ulonglong *)0x0) {
      *param_3 = param_1;
    }
  }
  else {
    uVar13 = param_2 >> 0x20;
    uVar11 = param_1 >> 0x20;
    uVar12 = (uint)(param_1 >> 0x20);
    if (uVar13 == 0) {
      if (uVar12 < (uint)param_2) {
        iVar4 = 0;
        __clzdi2();
        bVar5 = (byte)iVar4;
        if (iVar4 != 0) {
          param_2 = param_2 << (bVar5 & 0x1f);
          uVar11 = (param_1 & 0xffffffff) >> (-bVar5 & 0x1f) | uVar11 << (bVar5 & 0x1f);
          param_1 = param_1 << (bVar5 & 0x1f);
        }
        uVar13 = (param_2 & 0xffffffff) >> 0x10;
        uVar12 = (uint)param_2 & 0xffff;
        uVar6 = (uVar11 & 0xffffffff) / uVar13;
        lVar10 = uVar11 - uVar6 * uVar13;
        do {
          if (((uint)uVar6 < 0x10000) &&
             ((uint)uVar6 * uVar12 <=
              ((uint)(lVar10 << 0x10) | (uint)((param_1 & 0xffffffff) >> 0x10)))) break;
          lVar10 = lVar10 + uVar13;
          uVar6 = uVar6 - 1;
        } while ((uint)lVar10 < 0x10000);
        uVar7 = (uVar11 << 0x10 | (param_1 & 0xffffffff) >> 0x10) - uVar6 * param_2;
        uVar11 = (uVar7 & 0xffffffff) / uVar13;
        lVar10 = uVar7 - uVar11 * uVar13;
        do {
          if (((uint)uVar11 < 0x10000) &&
             ((uint)uVar11 * uVar12 <= ((uint)(lVar10 << 0x10) | (uint)(param_1 & 0xffff)))) break;
          lVar10 = lVar10 + uVar13;
          uVar11 = uVar11 - 1;
        } while ((uint)lVar10 < 0x10000);
        uVar13 = 0;
        uVar7 = ((uVar7 * 0x10000 | param_1 & 0xffff) - uVar11 * param_2 & 0xffffffff) >>
                (bVar5 & 0x1f);
        uVar11 = uVar11 + uVar6 * 0x10000;
      }
      else {
        uVar13 = uVar11 / (param_2 & 0xffffffff);
        uVar11 = uVar11 - uVar13 * param_2;
        iVar4 = 0;
        __clzdi2();
        bVar5 = (byte)iVar4;
        if (iVar4 != 0) {
          param_2 = param_2 << (bVar5 & 0x1f);
          uVar11 = uVar11 << (bVar5 & 0x1f) | (param_1 & 0xffffffff) >> (-bVar5 & 0x1f);
          param_1 = param_1 << (bVar5 & 0x1f);
        }
        uVar7 = (param_2 & 0xffffffff) >> 0x10;
        uVar12 = (uint)param_2 & 0xffff;
        uVar6 = (uVar11 & 0xffffffff) / uVar7;
        lVar10 = uVar11 - uVar6 * uVar7;
        do {
          if (((uint)uVar6 < 0x10000) &&
             ((uint)uVar6 * uVar12 <=
              ((uint)(lVar10 << 0x10) | (uint)((param_1 & 0xffffffff) >> 0x10)))) break;
          lVar10 = lVar10 + uVar7;
          uVar6 = uVar6 - 1;
        } while ((uint)lVar10 < 0x10000);
        uVar9 = (uVar11 << 0x10 | (param_1 & 0xffffffff) >> 0x10) - uVar6 * param_2;
        uVar11 = (uVar9 & 0xffffffff) / uVar7;
        lVar10 = uVar9 - uVar11 * uVar7;
        do {
          if (((uint)uVar11 < 0x10000) &&
             ((uint)uVar11 * uVar12 <= ((uint)(lVar10 << 0x10) | (uint)(param_1 & 0xffff)))) break;
          lVar10 = lVar10 + uVar7;
          uVar11 = uVar11 - 1;
        } while ((uint)lVar10 < 0x10000);
        uVar7 = ((uVar9 * 0x10000 | param_1 & 0xffff) - uVar11 * param_2 & 0xffffffff) >>
                (bVar5 & 0x1f);
        uVar11 = uVar11 + uVar6 * 0x10000;
        uVar13 = uVar13 << 0x20;
      }
      if (param_3 != (ulonglong *)0x0) {
        *param_3 = uVar7 & 0xffffffff;
      }
      return uVar13 | uVar11 & 0xffffffff;
    }
    iVar4 = 0;
    __clzdi2();
    if (iVar4 != 0) {
      bVar5 = (byte)iVar4;
      bVar16 = -bVar5 & 0x1f;
      uVar6 = (param_2 & 0xffffffff) >> bVar16 | uVar13 << (bVar5 & 0x1f);
      uVar7 = uVar11 << (bVar5 & 0x1f);
      uVar9 = (param_1 & 0xffffffff) >> bVar16;
      if ((int)uVar6 == 0) {
        uVar8 = uVar11 >> bVar16;
        uVar1 = uVar9 | uVar7;
      }
      else {
        uVar3 = 0;
        __clzdi2();
        uVar8 = uVar11 >> bVar16;
        uVar1 = uVar9 | uVar7;
        if ((int)(uVar3 & 0x1f) != 0) {
          sVar17 = (sbyte)(uVar3 & 0x1f);
          uVar6 = uVar6 << sVar17;
          uVar8 = (uVar11 >> bVar16) << sVar17 |
                  ((uVar9 | uVar7) & 0xffffffff) >> (-(char)uVar3 & 0x1fU);
          uVar1 = (uVar9 | uVar7) << sVar17;
        }
      }
      uVar9 = (uVar6 & 0xffffffff) >> 0x10;
      uVar2 = (uint)uVar6 & 0xffff;
      uVar7 = (uVar8 & 0xffffffff) / uVar9;
      lVar10 = uVar8 - uVar7 * uVar9;
      do {
        if (((uint)uVar7 < 0x10000) &&
           ((uint)uVar7 * uVar2 <= ((uint)(lVar10 << 0x10) | (uint)((uVar1 & 0xffffffff) >> 0x10))))
        break;
        lVar10 = lVar10 + uVar9;
        uVar7 = uVar7 - 1;
      } while ((uint)lVar10 < 0x10000);
      uVar8 = (uVar8 << 0x10 | (uVar1 & 0xffffffff) >> 0x10) - uVar7 * uVar6;
      uVar6 = (uVar8 & 0xffffffff) / uVar9;
      lVar10 = uVar8 - uVar6 * uVar9;
      do {
        if (((uint)uVar6 < 0x10000) &&
           ((uint)uVar6 * uVar2 <= ((uint)(lVar10 << 0x10) | (uint)uVar1 & 0xffff))) break;
        lVar10 = lVar10 + uVar9;
        uVar6 = uVar6 - 1;
      } while ((uint)lVar10 < 0x10000);
      uVar6 = uVar6 + uVar7 * 0x10000;
      uVar7 = (param_2 & 0xffffffff) * (uVar6 & 0xffffffff);
      lVar10 = uVar13 * (uVar6 & 0xffffffff);
      lVar14 = lVar10 + (uVar7 >> 0x20);
      uVar15 = (uint)lVar14;
      uVar2 = (uint)uVar7;
      if ((((int)((ulonglong)lVar10 >> 0x20) + (uint)(uVar15 < (uint)lVar10) != 0) ||
          (uVar12 < uVar15)) || ((uVar15 == uVar12 && ((uint)param_1 < uVar2)))) {
        uVar6 = uVar6 - 1;
        uVar7 = uVar7 - param_2;
        lVar14 = lVar14 - ((uVar2 < (uint)uVar7) + uVar13);
      }
      if (param_3 != (ulonglong *)0x0) {
        *param_3 = (uVar11 - lVar14) - (ulonglong)((uint)param_1 < (uint)(param_1 - uVar7)) << 0x20
                   | param_1 - uVar7 & 0xffffffff;
      }
      return uVar6 & 0xffffffff;
    }
    uVar11 = 1;
    if (param_3 != (ulonglong *)0x0) {
      *param_3 = param_1 - param_2;
      return 1;
    }
  }
  return uVar11;
}

