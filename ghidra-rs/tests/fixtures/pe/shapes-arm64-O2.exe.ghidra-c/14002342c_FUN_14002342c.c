
undefined1  [16]
FUN_14002342c(ulonglong param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4,
             ulonglong *param_5)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  bool bVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  undefined1 auVar15 [16];
  
  if (CARRY8(param_2,~param_4) || CARRY8(param_2 + ~param_4,(ulonglong)(param_3 <= param_1))) {
    if (param_4 == 0) {
      if (param_2 < param_3) {
        uVar7 = LZCOUNT(param_3);
        uVar6 = param_3 << (uVar7 & 0x3f);
        if (uVar7 == 0) {
          uVar6 = param_3;
        }
        uVar12 = uVar6 >> 0x20;
        uVar10 = param_1 >> ((ulonglong)(uint)-(int)uVar7 & 0x3f) | param_2 << (uVar7 & 0x3f);
        uVar11 = param_1 << (uVar7 & 0x3f);
        if (uVar7 == 0) {
          uVar10 = param_2;
          uVar11 = param_1;
        }
        uVar9 = 0;
        if (uVar12 != 0) {
          uVar9 = uVar10 / uVar12;
        }
        uVar8 = uVar10 - uVar9 * uVar12;
        do {
          if ((uVar9 >> 0x20 == 0) &&
             (uVar9 * (uVar6 & 0xffffffff) <= (uVar11 >> 0x20 | uVar8 << 0x20))) break;
          uVar8 = uVar8 + uVar12;
          uVar9 = uVar9 - 1;
        } while (uVar8 >> 0x20 == 0);
        uVar10 = (uVar11 >> 0x20 | uVar10 << 0x20) - uVar9 * uVar6;
        uVar8 = 0;
        if (uVar12 != 0) {
          uVar8 = uVar10 / uVar12;
        }
        uVar13 = uVar10 - uVar8 * uVar12;
        do {
          if ((uVar8 >> 0x20 == 0) &&
             (uVar8 * (uVar6 & 0xffffffff) <= (uVar11 & 0xffffffff | uVar13 << 0x20))) break;
          uVar13 = uVar13 + uVar12;
          uVar8 = uVar8 - 1;
        } while (uVar13 >> 0x20 == 0);
        uVar7 = (uVar11 & 0xffffffff | uVar10 << 0x20) - uVar8 * uVar6 >> (uVar7 & 0x3f);
        uVar6 = 0;
        uVar8 = uVar8 + (uVar9 << 0x20);
      }
      else {
        uVar6 = 0;
        if (param_3 != 0) {
          uVar6 = param_2 / param_3;
        }
        uVar10 = LZCOUNT(param_3);
        bVar5 = uVar10 == 0;
        uVar7 = param_3 << (uVar10 & 0x3f);
        if (bVar5) {
          uVar7 = param_3;
        }
        uVar11 = param_2 - uVar6 * param_3;
        uVar12 = uVar7 >> 0x20;
        uVar8 = uVar11 << (uVar10 & 0x3f) | param_1 >> ((ulonglong)(uint)-(int)uVar10 & 0x3f);
        if (bVar5) {
          uVar8 = uVar11;
        }
        uVar11 = 0;
        if (uVar12 != 0) {
          uVar11 = uVar8 / uVar12;
        }
        uVar9 = param_1 << (uVar10 & 0x3f);
        if (bVar5) {
          uVar9 = param_1;
        }
        uVar13 = uVar8 - uVar11 * uVar12;
        do {
          if ((uVar11 >> 0x20 == 0) &&
             (uVar11 * (uVar7 & 0xffffffff) <= (uVar9 >> 0x20 | uVar13 << 0x20))) break;
          uVar13 = uVar13 + uVar12;
          uVar11 = uVar11 - 1;
        } while (uVar13 >> 0x20 == 0);
        uVar13 = (uVar9 >> 0x20 | uVar8 << 0x20) - uVar11 * uVar7;
        uVar8 = 0;
        if (uVar12 != 0) {
          uVar8 = uVar13 / uVar12;
        }
        uVar14 = uVar13 - uVar8 * uVar12;
        do {
          if ((uVar8 >> 0x20 == 0) &&
             (uVar8 * (uVar7 & 0xffffffff) <= (uVar9 & 0xffffffff | uVar14 << 0x20))) break;
          uVar14 = uVar14 + uVar12;
          uVar8 = uVar8 - 1;
        } while (uVar14 >> 0x20 == 0);
        uVar7 = (uVar9 & 0xffffffff | uVar13 << 0x20) - uVar8 * uVar7 >> (uVar10 & 0x3f);
        uVar8 = uVar8 + (uVar11 << 0x20);
      }
      if (param_5 != (ulonglong *)0x0) {
        *param_5 = uVar7;
        param_5[1] = 0;
      }
      goto LAB_140023748;
    }
    uVar6 = LZCOUNT(param_4);
    if (uVar6 == 0) {
      uVar6 = 0;
      if (param_5 != (ulonglong *)0x0) {
        *param_5 = param_1 - param_3;
        param_5[1] = param_2 - (param_4 + (param_1 < param_3));
      }
      uVar8 = 1;
      goto LAB_140023748;
    }
    uVar10 = (ulonglong)(uint)-(int)uVar6;
    uVar8 = param_2 >> (uVar10 & 0x3f);
    uVar7 = param_3 >> (uVar10 & 0x3f) | param_4 << (uVar6 & 0x3f);
    uVar11 = param_1 >> (uVar10 & 0x3f) | param_2 << (uVar6 & 0x3f);
    uVar10 = LZCOUNT(uVar7);
    uVar6 = uVar10 & 0x3f;
    if (uVar6 != 0) {
      uVar7 = uVar7 << uVar6;
      uVar10 = uVar11 >> ((ulonglong)(uint)-(int)uVar10 & 0x3f);
      uVar11 = uVar11 << uVar6;
      uVar8 = uVar8 << uVar6 | uVar10;
    }
    uVar10 = uVar7 >> 0x20;
    uVar6 = 0;
    if (uVar10 != 0) {
      uVar6 = uVar8 / uVar10;
    }
    uVar12 = uVar8 - uVar6 * uVar10;
    do {
      if ((uVar6 >> 0x20 == 0) &&
         (uVar6 * (uVar7 & 0xffffffff) <= (uVar11 >> 0x20 | uVar12 << 0x20))) break;
      uVar12 = uVar12 + uVar10;
      uVar6 = uVar6 - 1;
    } while (uVar12 >> 0x20 == 0);
    uVar12 = (uVar11 >> 0x20 | uVar8 << 0x20) - uVar6 * uVar7;
    uVar8 = 0;
    if (uVar10 != 0) {
      uVar8 = uVar12 / uVar10;
    }
    uVar12 = uVar12 - uVar8 * uVar10;
    do {
      if ((uVar8 >> 0x20 == 0) &&
         (uVar8 * (uVar7 & 0xffffffff) <= (uVar11 & 0xffffffff | uVar12 << 0x20))) break;
      uVar12 = uVar12 + uVar10;
      uVar8 = uVar8 - 1;
    } while (uVar12 >> 0x20 == 0);
    uVar8 = uVar8 + (uVar6 << 0x20);
    auVar1._8_8_ = 0;
    auVar1._0_8_ = param_3;
    auVar3._8_8_ = 0;
    auVar3._0_8_ = uVar8;
    uVar10 = SUB168(auVar1 * auVar3,8);
    auVar2._8_8_ = 0;
    auVar2._0_8_ = param_4;
    auVar4._8_8_ = 0;
    auVar4._0_8_ = uVar8;
    uVar6 = param_4 * uVar8 + uVar10;
    uVar7 = param_3 * uVar8;
    if ((SUB168(auVar2 * auVar4,8) != -(ulonglong)CARRY8(param_4 * uVar8,uVar10) || param_2 < uVar6)
       || ((uVar6 == param_2 && (param_1 < uVar7)))) {
      bVar5 = uVar7 < param_3;
      uVar7 = uVar7 - param_3;
      uVar8 = uVar8 - 1;
      uVar6 = (-param_4 - (ulonglong)bVar5) + uVar6;
    }
    if (param_5 != (ulonglong *)0x0) {
      *param_5 = param_1 - uVar7;
      param_5[1] = param_2 - (uVar6 + (param_1 < uVar7));
    }
  }
  else {
    uVar8 = 0;
    if (param_5 != (ulonglong *)0x0) {
      uVar6 = 0;
      *param_5 = param_1;
      param_5[1] = param_2;
      goto LAB_140023748;
    }
  }
  uVar6 = 0;
LAB_140023748:
  auVar15._8_8_ = uVar6;
  auVar15._0_8_ = uVar8;
  return auVar15;
}

