
/* WARNING: Removing unreachable block (ram,0x0027c920) */
/* WARNING: Removing unreachable block (ram,0x0027c950) */
/* WARNING: Removing unreachable block (ram,0x0027ca78) */
/* WARNING: Removing unreachable block (ram,0x0027c8c8) */
/* WARNING: Removing unreachable block (ram,0x0027ca5c) */
/* WARNING: Removing unreachable block (ram,0x0027cb28) */
/* WARNING: Removing unreachable block (ram,0x0027cc7c) */

ulonglong FUN_0027c8c8(ulonglong param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4,
                      ulonglong *param_5)

{
  ulonglong uVar1;
  sbyte sVar2;
  byte bVar5;
  longlong lVar3;
  longlong lVar4;
  byte bVar7;
  longlong lVar6;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  bool bVar14;
  
  bVar14 = param_3 <= param_1;
  if (param_1 == param_3) {
    bVar14 = param_4 <= param_2;
  }
  if (bVar14) {
    if (param_3 != 0) {
      uVar12 = param_3;
      __clzdi2();
      if (uVar12 == 0) {
        if (param_5 != (ulonglong *)0x0) {
          param_5[1] = param_2 - param_4;
          *param_5 = (param_1 - param_3) - (ulonglong)(param_2 < param_4);
          return 0;
        }
      }
      else {
        bVar5 = (byte)uVar12;
        bVar7 = -bVar5 & 0x3f;
        uVar13 = param_4 >> bVar7 | param_3 << (bVar5 & 0x3f);
        uVar12 = param_1 << (bVar5 & 0x3f);
        uVar9 = param_2 >> bVar7;
        if (uVar13 == 0) {
          uVar8 = param_1 >> bVar7;
          uVar1 = uVar9 | uVar12;
        }
        else {
          uVar10 = uVar13;
          __clzdi2();
          uVar8 = param_1 >> bVar7;
          uVar1 = uVar9 | uVar12;
          if ((uVar10 & 0x3f) != 0) {
            sVar2 = (sbyte)(uVar10 & 0x3f);
            uVar13 = uVar13 << sVar2;
            uVar8 = (param_1 >> bVar7) << sVar2 | (uVar9 | uVar12) >> (-(char)uVar10 & 0x3fU);
            uVar1 = (uVar9 | uVar12) << sVar2;
          }
        }
        uVar9 = uVar13 >> 0x20;
        uVar12 = uVar8 / uVar9;
        uVar10 = uVar8 - uVar12 * uVar9;
        do {
          if ((uVar12 < 0x100000000) &&
             (uVar12 * (uVar13 & 0xffffffff) <= (uVar10 << 0x20 | uVar1 >> 0x20))) break;
          uVar10 = uVar10 + uVar9;
          uVar12 = uVar12 - 1;
        } while (uVar10 < 0x100000000);
        uVar8 = (uVar8 << 0x20 | uVar1 >> 0x20) - uVar12 * uVar13;
        uVar10 = uVar8 / uVar9;
        uVar8 = uVar8 - uVar10 * uVar9;
        do {
          if ((uVar10 < 0x100000000) &&
             (uVar10 * (uVar13 & 0xffffffff) <= (uVar8 << 0x20 | uVar1 & 0xffffffff))) break;
          uVar8 = uVar8 + uVar9;
          uVar10 = uVar10 - 1;
        } while (uVar8 < 0x100000000);
        lVar6 = uVar10 + (uVar12 << 0x20);
        lVar3 = 0;
        uVar12 = param_4;
        __multi3(0,param_4,0,lVar6);
        lVar4 = 0;
        uVar9 = param_3;
        __multi3(0,param_3,0,lVar6);
        uVar13 = uVar9 + lVar3;
        if (((lVar4 != -(ulonglong)(uVar13 < uVar9)) || (param_1 < uVar13)) ||
           ((uVar9 = uVar12, uVar13 == param_1 && (param_2 < uVar12)))) {
          uVar9 = uVar12 - param_4;
          uVar13 = uVar13 - ((uVar12 < uVar9) + param_3);
        }
        if (param_5 != (ulonglong *)0x0) {
          param_5[1] = param_2 - uVar9;
          *param_5 = (param_1 - uVar13) - (ulonglong)(param_2 < param_2 - uVar9);
        }
      }
      return 0;
    }
    uVar9 = param_4;
    if (param_1 < param_4) {
      __clzdi2();
      if (uVar9 != 0) {
        bVar5 = (byte)uVar9;
        param_4 = param_4 << (bVar5 & 0x3f);
        param_1 = param_2 >> (-bVar5 & 0x3f) | param_1 << (bVar5 & 0x3f);
        param_2 = param_2 << (bVar5 & 0x3f);
      }
      uVar10 = param_4 >> 0x20;
      uVar13 = param_2 & 0xffffffff;
      uVar1 = param_1 / uVar10;
      uVar12 = param_1 - uVar1 * uVar10;
      do {
        if ((uVar1 < 0x100000000) &&
           (uVar1 * (param_4 & 0xffffffff) <= (uVar12 << 0x20 | param_2 >> 0x20))) break;
        uVar12 = uVar12 + uVar10;
        uVar1 = uVar1 - 1;
      } while (uVar12 < 0x100000000);
      uVar8 = (param_1 << 0x20 | param_2 >> 0x20) - uVar1 * param_4;
      uVar11 = uVar8 / uVar10;
      uVar12 = uVar8 - uVar11 * uVar10;
      do {
        if ((uVar11 < 0x100000000) && (uVar11 * (param_4 & 0xffffffff) <= (uVar12 << 0x20 | uVar13))
           ) break;
        uVar12 = uVar12 + uVar10;
        uVar11 = uVar11 - 1;
      } while (uVar12 < 0x100000000);
      uVar12 = 0;
    }
    else {
      uVar12 = param_1 / param_4;
      param_1 = param_1 - uVar12 * param_4;
      __clzdi2();
      if (uVar9 != 0) {
        bVar5 = (byte)uVar9;
        param_4 = param_4 << (bVar5 & 0x3f);
        param_1 = param_1 << (bVar5 & 0x3f) | param_2 >> (-bVar5 & 0x3f);
        param_2 = param_2 << (bVar5 & 0x3f);
      }
      uVar1 = param_4 >> 0x20;
      uVar13 = param_2 & 0xffffffff;
      uVar10 = param_1 / uVar1;
      uVar8 = param_1 - uVar10 * uVar1;
      do {
        if ((uVar10 < 0x100000000) &&
           (uVar10 * (param_4 & 0xffffffff) <= (uVar8 << 0x20 | param_2 >> 0x20))) break;
        uVar8 = uVar8 + uVar1;
        uVar10 = uVar10 - 1;
      } while (uVar8 < 0x100000000);
      uVar8 = (param_1 << 0x20 | param_2 >> 0x20) - uVar10 * param_4;
      uVar11 = uVar8 / uVar1;
      uVar10 = uVar8 - uVar11 * uVar1;
      do {
        if ((uVar11 < 0x100000000) && (uVar11 * (param_4 & 0xffffffff) <= (uVar10 << 0x20 | uVar13))
           ) break;
        uVar10 = uVar10 + uVar1;
        uVar11 = uVar11 - 1;
      } while (uVar10 < 0x100000000);
    }
    if (param_5 != (ulonglong *)0x0) {
      param_5[1] = (uVar8 << 0x20 | uVar13) - uVar11 * param_4 >> ((byte)uVar9 & 0x3f);
      *param_5 = 0;
      return uVar12;
    }
  }
  else {
    uVar12 = 0;
    if (param_5 != (ulonglong *)0x0) {
      *param_5 = param_1;
      param_5[1] = param_2;
    }
  }
  return uVar12;
}

