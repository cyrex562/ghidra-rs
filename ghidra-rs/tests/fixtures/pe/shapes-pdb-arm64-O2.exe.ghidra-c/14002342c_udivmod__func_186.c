
ulong128 udivmod__func_186(ulong128 param_1,ulong128 param_2,ulong128 *param_3)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  bool bVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  
  uVar7 = SUB168((undefined1  [16])param_2 >> 0x40,0);
  uVar11 = (ulonglong)param_2;
  uVar16 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar14 = (ulonglong)param_1;
  if (CARRY8(uVar16,~uVar7) || CARRY8(uVar16 + ~uVar7,(ulonglong)(uVar11 <= uVar14))) {
    if (uVar7 == 0) {
      if (uVar16 < uVar11) {
        uVar8 = LZCOUNT(uVar11);
        uVar7 = uVar11 << (uVar8 & 0x3f);
        if (uVar8 == 0) {
          uVar7 = uVar11;
        }
        auVar5._8_8_ = uVar14 >> ((ulonglong)(uint)-(int)uVar8 & 0x3f) | uVar16 << (uVar8 & 0x3f);
        auVar5._0_8_ = uVar14 << (uVar8 & 0x3f);
        uVar14 = uVar7 >> 0x20;
        if (uVar8 == 0) {
          auVar5 = (undefined1  [16])param_1;
        }
        uVar16 = auVar5._8_8_;
        uVar9 = auVar5._0_8_ >> 0x20;
        uVar11 = 0;
        if (uVar14 != 0) {
          uVar11 = uVar16 / uVar14;
        }
        uVar13 = auVar5._0_8_ & 0xffffffff;
        uVar12 = uVar16 - uVar11 * uVar14;
        do {
          if ((uVar11 >> 0x20 == 0) && (uVar11 * (uVar7 & 0xffffffff) <= (uVar9 | uVar12 << 0x20)))
          break;
          uVar12 = uVar12 + uVar14;
          uVar11 = uVar11 - 1;
        } while (uVar12 >> 0x20 == 0);
        uVar16 = (uVar9 | uVar16 << 0x20) - uVar11 * uVar7;
        uVar10 = 0;
        if (uVar14 != 0) {
          uVar10 = uVar16 / uVar14;
        }
        uVar9 = uVar16 - uVar10 * uVar14;
        do {
          if ((uVar10 >> 0x20 == 0) && (uVar10 * (uVar7 & 0xffffffff) <= (uVar13 | uVar9 << 0x20)))
          break;
          uVar9 = uVar9 + uVar14;
          uVar10 = uVar10 - 1;
        } while (uVar9 >> 0x20 == 0);
        uVar14 = (uVar13 | uVar16 << 0x20) - uVar10 * uVar7 >> (uVar8 & 0x3f);
        uVar8 = 0;
        uVar10 = uVar10 + (uVar11 << 0x20);
      }
      else {
        uVar8 = 0;
        if (uVar11 != 0) {
          uVar8 = uVar16 / uVar11;
        }
        uVar9 = LZCOUNT(uVar11);
        bVar6 = uVar9 == 0;
        uVar7 = uVar11 << (uVar9 & 0x3f);
        if (bVar6) {
          uVar7 = uVar11;
        }
        uVar16 = uVar16 - uVar8 * uVar11;
        uVar12 = uVar7 >> 0x20;
        uVar11 = uVar16 << (uVar9 & 0x3f) | uVar14 >> ((ulonglong)(uint)-(int)uVar9 & 0x3f);
        if (bVar6) {
          uVar11 = uVar16;
        }
        uVar16 = 0;
        if (uVar12 != 0) {
          uVar16 = uVar11 / uVar12;
        }
        uVar13 = uVar14 << (uVar9 & 0x3f);
        if (bVar6) {
          uVar13 = uVar14;
        }
        uVar14 = uVar11 - uVar16 * uVar12;
        do {
          if ((uVar16 >> 0x20 == 0) &&
             (uVar16 * (uVar7 & 0xffffffff) <= (uVar13 >> 0x20 | uVar14 << 0x20))) break;
          uVar14 = uVar14 + uVar12;
          uVar16 = uVar16 - 1;
        } while (uVar14 >> 0x20 == 0);
        uVar14 = (uVar13 >> 0x20 | uVar11 << 0x20) - uVar16 * uVar7;
        uVar10 = 0;
        if (uVar12 != 0) {
          uVar10 = uVar14 / uVar12;
        }
        uVar11 = uVar14 - uVar10 * uVar12;
        do {
          if ((uVar10 >> 0x20 == 0) &&
             (uVar10 * (uVar7 & 0xffffffff) <= (uVar13 & 0xffffffff | uVar11 << 0x20))) break;
          uVar11 = uVar11 + uVar12;
          uVar10 = uVar10 - 1;
        } while (uVar11 >> 0x20 == 0);
        uVar14 = (uVar13 & 0xffffffff | uVar14 << 0x20) - uVar10 * uVar7 >> (uVar9 & 0x3f);
        uVar10 = uVar10 + (uVar16 << 0x20);
      }
      if (param_3 != (ulong128 *)0x0) {
        *(ulonglong *)param_3 = uVar14;
        *(undefined8 *)((longlong)param_3 + 8) = 0;
      }
      goto LAB_140023748;
    }
    uVar8 = LZCOUNT(uVar7);
    if (uVar8 == 0) {
      uVar8 = 0;
      if (param_3 != (ulong128 *)0x0) {
        *(ulonglong *)param_3 = uVar14 - uVar11;
        *(ulonglong *)((longlong)param_3 + 8) = uVar16 - (uVar7 + (uVar14 < uVar11));
      }
      uVar10 = 1;
      goto LAB_140023748;
    }
    uVar12 = (ulonglong)(uint)-(int)uVar8;
    uVar13 = uVar16 >> (uVar12 & 0x3f);
    uVar9 = uVar11 >> (uVar12 & 0x3f) | uVar7 << (uVar8 & 0x3f);
    uVar15 = uVar14 >> (uVar12 & 0x3f) | uVar16 << (uVar8 & 0x3f);
    uVar12 = LZCOUNT(uVar9);
    uVar8 = uVar12 & 0x3f;
    if (uVar8 != 0) {
      uVar9 = uVar9 << uVar8;
      uVar12 = uVar15 >> ((ulonglong)(uint)-(int)uVar12 & 0x3f);
      uVar15 = uVar15 << uVar8;
      uVar13 = uVar13 << uVar8 | uVar12;
    }
    uVar12 = uVar9 >> 0x20;
    uVar8 = 0;
    if (uVar12 != 0) {
      uVar8 = uVar13 / uVar12;
    }
    uVar10 = uVar13 - uVar8 * uVar12;
    do {
      if ((uVar8 >> 0x20 == 0) &&
         (uVar8 * (uVar9 & 0xffffffff) <= (uVar15 >> 0x20 | uVar10 << 0x20))) break;
      uVar10 = uVar10 + uVar12;
      uVar8 = uVar8 - 1;
    } while (uVar10 >> 0x20 == 0);
    uVar13 = (uVar15 >> 0x20 | uVar13 << 0x20) - uVar8 * uVar9;
    uVar10 = 0;
    if (uVar12 != 0) {
      uVar10 = uVar13 / uVar12;
    }
    uVar13 = uVar13 - uVar10 * uVar12;
    do {
      if ((uVar10 >> 0x20 == 0) &&
         (uVar10 * (uVar9 & 0xffffffff) <= (uVar15 & 0xffffffff | uVar13 << 0x20))) break;
      uVar13 = uVar13 + uVar12;
      uVar10 = uVar10 - 1;
    } while (uVar13 >> 0x20 == 0);
    uVar10 = uVar10 + (uVar8 << 0x20);
    auVar1._8_8_ = 0;
    auVar1._0_8_ = uVar11;
    auVar3._8_8_ = 0;
    auVar3._0_8_ = uVar10;
    uVar12 = SUB168(auVar1 * auVar3,8);
    auVar2._8_8_ = 0;
    auVar2._0_8_ = uVar7;
    auVar4._8_8_ = 0;
    auVar4._0_8_ = uVar10;
    uVar8 = uVar7 * uVar10 + uVar12;
    uVar9 = uVar11 * uVar10;
    if ((SUB168(auVar2 * auVar4,8) != -(ulonglong)CARRY8(uVar7 * uVar10,uVar12) || uVar16 < uVar8)
       || ((uVar8 == uVar16 && (uVar14 < uVar9)))) {
      bVar6 = uVar9 < uVar11;
      uVar9 = uVar9 - uVar11;
      uVar10 = uVar10 - 1;
      uVar8 = (-uVar7 - (ulonglong)bVar6) + uVar8;
    }
    if (param_3 != (ulong128 *)0x0) {
      *(ulonglong *)param_3 = uVar14 - uVar9;
      *(ulonglong *)((longlong)param_3 + 8) = uVar16 - (uVar8 + (uVar14 < uVar9));
    }
  }
  else {
    uVar10 = 0;
    if (param_3 != (ulong128 *)0x0) {
      uVar8 = 0;
      *param_3 = param_1;
      goto LAB_140023748;
    }
  }
  uVar8 = 0;
LAB_140023748:
  return CONCAT88(uVar8,uVar10);
}

