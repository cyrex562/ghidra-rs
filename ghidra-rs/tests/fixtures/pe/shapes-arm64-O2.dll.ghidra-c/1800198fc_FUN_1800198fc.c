
undefined1  [16] FUN_1800198fc(ulonglong param_1,ulonglong param_2,ulonglong param_3,uint param_4)

{
  uint uVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  bool bVar23;
  uint uVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  ulonglong uVar31;
  int iVar32;
  ulonglong uVar33;
  ulonglong uVar34;
  ulonglong uVar35;
  int iVar36;
  ulonglong uVar37;
  longlong lVar38;
  ulonglong uVar39;
  ulonglong uVar40;
  ulonglong uVar41;
  ulonglong uVar42;
  undefined1 auVar43 [16];
  
  uVar24 = (uint)param_2;
  uVar2 = param_4 ^ uVar24;
  uVar1 = (uint)(short)uVar2;
  if ((((uVar24 & 0x7fff) - 0x7fff & 0xffff) < 0x8002) ||
     (((param_4 & 0x7fff) - 0x7fff & 0xffff) < 0x8002)) {
    uVar33 = (ulonglong)(uVar24 & 0x7fff);
    if (0x7fff < uVar33 || CARRY8(uVar33 - 0x8000,(ulonglong)(0x8000000000000000 < param_1))) {
      uVar33 = param_1 | 0x4000000000000000;
      goto LAB_180019c80;
    }
    uVar35 = (ulonglong)(param_4 & 0x7fff);
    if (0x7fff < uVar35 || CARRY8(uVar35 - 0x8000,(ulonglong)(0x8000000000000000 < param_3))) {
      uVar33 = param_3 | 0x4000000000000000;
      param_2 = (ulonglong)param_4;
      goto LAB_180019c80;
    }
    if (uVar33 == 0x7fff && param_1 == 0x8000000000000000) {
      uVar33 = 0xc000000000000000;
      if (param_3 != 0x8000000000000000 || uVar35 != 0x7fff) {
        uVar33 = 0x8000000000000000;
      }
      uVar1 = 0x7fff;
      if (param_3 != 0x8000000000000000 || uVar35 != 0x7fff) {
        uVar1 = uVar2 | 0x7fff;
      }
      param_2 = (ulonglong)uVar1;
      goto LAB_180019c80;
    }
    if (uVar35 != 0x7fff || param_3 != 0x8000000000000000) {
      if (param_1 != 0 || uVar33 != 0) {
        if (param_3 != 0 || uVar35 != 0) {
          if (uVar33 != 0 || CARRY8(uVar33 - 1,(ulonglong)(0x7fffffffffffffff < param_1))) {
            uVar33 = 0;
            iVar36 = 0;
          }
          else {
            uVar25 = LZCOUNT(param_1);
            uVar31 = param_1 >> 1;
            uVar33 = param_1 << (uVar25 & 0x3f);
            bVar23 = (uVar25 & 0x40) == 0;
            param_1 = 0;
            if (bVar23) {
              param_1 = uVar33;
            }
            iVar36 = 1 - (uint)uVar25;
            if (bVar23) {
              uVar33 = uVar31 >> ((ulonglong)~(uint)uVar25 & 0x3f);
            }
          }
          uVar27 = LZCOUNT(param_3);
          uVar25 = param_3 << (uVar27 & 0x3f);
          bVar23 = (uVar27 & 0x40) == 0;
          uVar31 = uVar25;
          if (bVar23) {
            uVar31 = (param_3 >> 1) >> ((ulonglong)~(uint)uVar27 & 0x3f);
          }
          uVar28 = 0;
          if (bVar23) {
            uVar28 = uVar25;
          }
          uVar31 = uVar31 & 0xffff;
          iVar32 = (uint)uVar27 + iVar36 + -1;
          if (uVar35 != 0 || CARRY8(uVar35 - 1,(ulonglong)(0x7fffffffffffffff < param_3))) {
            uVar31 = 0;
            iVar32 = iVar36;
            uVar28 = param_3;
          }
          param_3 = uVar28;
          goto LAB_180019948;
        }
        goto LAB_180019b60;
      }
      if (param_3 == 0 && uVar35 == 0) {
        param_2 = 0x7fff;
        uVar33 = 0xc000000000000000;
        goto LAB_180019c80;
      }
    }
LAB_180019c78:
    uVar33 = 0;
    param_2 = (ulonglong)(uVar1 & 0x8000);
  }
  else {
    uVar31 = 0;
    uVar33 = 0;
    iVar32 = 0;
LAB_180019948:
    uVar34 = param_1 >> 0x3e | (uVar33 & 0x3fff) << 2;
    iVar32 = iVar32 + ((uVar24 & 0x7fff) - (param_4 & 0x7fff));
    uVar33 = 0x7504f333f9de6484 - param_3;
    auVar3._8_8_ = 0;
    auVar3._0_8_ = param_3;
    auVar13._8_8_ = 0;
    auVar13._0_8_ = uVar33;
    lVar38 = SUB168(auVar3 * auVar13,8) + uVar31 * uVar33;
    auVar4._8_8_ = 0;
    auVar4._0_8_ = -lVar38;
    auVar14._8_8_ = 0;
    auVar14._0_8_ = uVar33;
    uVar33 = -(lVar38 * uVar33) >> 0x3f | SUB168(auVar4 * auVar14,8) << 1;
    auVar5._8_8_ = 0;
    auVar5._0_8_ = uVar33;
    auVar15._8_8_ = 0;
    auVar15._0_8_ = param_3;
    lVar38 = SUB168(auVar5 * auVar15,8) + uVar33 * uVar31;
    auVar6._8_8_ = 0;
    auVar6._0_8_ = uVar33;
    auVar16._8_8_ = 0;
    auVar16._0_8_ = -lVar38;
    uVar33 = -(lVar38 * uVar33) >> 0x3f | SUB168(auVar6 * auVar16,8) << 1;
    auVar7._8_8_ = 0;
    auVar7._0_8_ = uVar33;
    auVar17._8_8_ = 0;
    auVar17._0_8_ = param_3;
    lVar38 = SUB168(auVar7 * auVar17,8) + uVar33 * uVar31;
    auVar8._8_8_ = 0;
    auVar8._0_8_ = uVar33;
    auVar18._8_8_ = 0;
    auVar18._0_8_ = -lVar38;
    uVar33 = -(lVar38 * uVar33) >> 0x3f | SUB168(auVar8 * auVar18,8) << 1;
    auVar9._8_8_ = 0;
    auVar9._0_8_ = uVar33;
    auVar19._8_8_ = 0;
    auVar19._0_8_ = param_3;
    lVar38 = SUB168(auVar9 * auVar19,8) + uVar33 * uVar31;
    auVar10._8_8_ = 0;
    auVar10._0_8_ = uVar33;
    auVar20._8_8_ = 0;
    auVar20._0_8_ = -lVar38;
    uVar33 = -(lVar38 * uVar33) >> 0x3f | SUB168(auVar10 * auVar20,8) << 1;
    auVar11._8_8_ = 0;
    auVar11._0_8_ = uVar33;
    auVar21._8_8_ = 0;
    auVar21._0_8_ = param_3;
    lVar38 = SUB168(auVar11 * auVar21,8) + uVar33 * uVar31;
    auVar12._8_8_ = 0;
    auVar12._0_8_ = uVar33;
    auVar22._8_8_ = 0;
    auVar22._0_8_ = -lVar38;
    uVar39 = (-(lVar38 * uVar33) >> 0x3f | SUB168(auVar12 * auVar22,8) << 1) - 1;
    uVar37 = uVar39 >> 0x20;
    uVar25 = uVar39 & 0xffffffff;
    uVar29 = (uVar39 & 0xffffffff) * (param_3 & 0xffffffff);
    uVar28 = uVar25 * (param_3 >> 0x20);
    uVar27 = uVar37 * (param_3 & 0xffffffff);
    uVar35 = uVar27 + uVar28;
    uVar33 = uVar35 << 0x20;
    lVar38 = uVar29 + uVar33;
    uVar26 = -lVar38;
    uVar40 = -((uVar35 >> 0x20 | (ulonglong)CARRY8(uVar27,uVar28) << 0x20) +
               uVar37 * (param_3 >> 0x20) + (ulonglong)CARRY8(uVar29,uVar33) +
              (ulonglong)(lVar38 != 0));
    uVar27 = (uVar26 & 0xffffffff) * uVar37;
    uVar30 = (uVar40 & 0xffffffff) * uVar37;
    uVar42 = (uVar40 >> 0x20) * uVar25;
    uVar25 = (uVar26 >> 0x20) * uVar25;
    uVar41 = (uVar40 & 0xffffffff) * (uVar39 & 0xffffffff);
    uVar33 = uVar30 + uVar42;
    uVar28 = (uVar26 >> 0x20) * uVar37;
    uVar35 = uVar27 + uVar25;
    uVar29 = uVar35 >> 0x20 | (ulonglong)CARRY8(uVar27,uVar25) << 0x20;
    uVar25 = uVar28 + uVar41;
    uVar28 = (ulonglong)CARRY8(uVar28,uVar41);
    uVar27 = uVar25 + uVar29;
    if (CARRY8(uVar25,uVar29)) {
      uVar28 = uVar28 + 1;
    }
    uVar25 = uVar33 << 0x20;
    uVar29 = uVar27 + uVar25;
    if (CARRY8(uVar27,uVar25)) {
      uVar28 = uVar28 + 1;
    }
    bVar23 = CARRY8((uVar26 & 0xffffffff) * (uVar39 & 0xffffffff),uVar35 << 0x20);
    uVar26 = param_1 >> 0x1e & 0xffffffff;
    uVar27 = uVar29 + bVar23;
    uVar35 = uVar27 - 2;
    uVar25 = uVar35 >> 0x20;
    uVar39 = uVar28 + (uVar33 >> 0x20 | (ulonglong)CARRY8(uVar30,uVar42) << 0x20) +
                      (uVar40 >> 0x20) * uVar37 + (ulonglong)CARRY8(uVar29,(ulonglong)bVar23) + -1 +
             (ulonglong)(1 < uVar27);
    uVar27 = param_1 << 2 & 0xffffffff;
    uVar28 = (uVar35 & 0xffffffff) * uVar34;
    uVar37 = uVar39 >> 0x20;
    uVar40 = (uVar35 & 0xffffffff) * uVar26;
    uVar41 = uVar25 * uVar27;
    uVar27 = uVar27 * uVar37;
    uVar30 = (uVar39 & 0xffffffff) * uVar34;
    uVar29 = (uVar39 & 0xffffffff) * uVar26;
    uVar33 = uVar28 + uVar25 * uVar26;
    uVar28 = (ulonglong)CARRY8(uVar28,uVar25 * uVar26);
    uVar35 = uVar25 * uVar34 + uVar27;
    uVar39 = (uVar39 & 0xffffffff) * (param_1 << 2 & 0xffffffff);
    uVar27 = (ulonglong)CARRY8(uVar25 * uVar34,uVar27);
    uVar25 = uVar35 + uVar29;
    if (CARRY8(uVar35,uVar29)) {
      uVar27 = uVar27 + 1;
    }
    uVar29 = uVar30 + uVar26 * uVar37;
    uVar35 = uVar37 * uVar34 << 0x20;
    uVar42 = uVar29 + uVar35;
    lVar38 = (ulonglong)CARRY8(uVar30,uVar26 * uVar37) + (uVar37 * uVar34 >> 0x20) +
             (ulonglong)CARRY8(uVar29,uVar35);
    uVar26 = uVar40 + uVar41 >> 0x20 | (ulonglong)CARRY8(uVar40,uVar41) << 0x20;
    uVar35 = uVar42 + uVar28 + (ulonglong)CARRY8(uVar33,uVar39);
    uVar27 = uVar25 >> 0x20 | uVar27 << 0x20;
    if (CARRY8(uVar42,uVar28) || CARRY8(uVar42 + uVar28,(ulonglong)CARRY8(uVar33,uVar39))) {
      lVar38 = lVar38 + 1;
    }
    uVar29 = (ulonglong)CARRY8(uVar33 + uVar39,uVar26);
    uVar28 = uVar35 + uVar27;
    if (CARRY8(uVar35,uVar27)) {
      lVar38 = lVar38 + 1;
    }
    bVar23 = CARRY8(uVar33 + uVar39 + uVar26,uVar25 << 0x20);
    uVar33 = uVar28 + uVar29 + (ulonglong)bVar23;
    if (CARRY8(uVar28,uVar29) || CARRY8(uVar28 + uVar29,(ulonglong)bVar23)) {
      lVar38 = lVar38 + 1;
    }
    iVar36 = iVar32 + -1;
    if (lVar38 != 0) {
      uVar33 = uVar33 >> 1 | lVar38 << 0x3f;
      iVar36 = iVar32;
    }
    if (iVar36 < 0x4000) {
      uVar2 = iVar36 + 0x3fff;
      if (-0x3fff < iVar36) {
        uVar35 = (ulonglong)
                 (uVar31 >> 1 == 0 &&
                 !CARRY8((uVar31 >> 1) - 1,
                         (ulonglong)(-(uVar33 * param_3) <= (param_3 >> 1 | uVar31 << 0x3f))));
        if (CARRY8(uVar33,uVar35)) {
          uVar2 = iVar36 + 0x4000;
        }
        uVar33 = uVar33 + uVar35 | 0x8000000000000000;
        param_2 = (ulonglong)((uVar2 | uVar1 & 0xffff8000) & 0xffff);
        goto LAB_180019c80;
      }
      if (((uVar2 != 0) ||
          (uVar31 >> 1 != 0 ||
           CARRY8((uVar31 >> 1) - 1,
                  (ulonglong)(-(uVar33 * param_3) <= (param_3 >> 1 | uVar31 << 0x3f))))) ||
         (uVar33 != 0x7fffffffffffffff)) goto LAB_180019c78;
      uVar2 = uVar1 & 0x8000 | 1;
    }
    else {
LAB_180019b60:
      uVar2 = uVar2 | 0x7fff;
    }
    param_2 = (ulonglong)uVar2;
    uVar33 = 0x8000000000000000;
  }
LAB_180019c80:
  auVar43._8_8_ = param_2 & 0xffff;
  auVar43._0_8_ = uVar33;
  return auVar43;
}

