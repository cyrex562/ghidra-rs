
undefined1  [16] FUN_18000bce4(ulonglong param_1,ulonglong param_2)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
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
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [16];
  bool bVar31;
  ulonglong uVar32;
  longlong lVar33;
  ulonglong uVar34;
  longlong lVar35;
  ulonglong uVar36;
  ulonglong uVar37;
  ulonglong uVar38;
  ulonglong uVar39;
  ulonglong uVar40;
  ulonglong uVar41;
  undefined1 auVar42 [16];
  undefined1 auVar43 [16];
  
  auVar43._8_8_ = param_2;
  auVar43._0_8_ = param_1;
  auVar30._8_8_ = param_2;
  auVar30._0_8_ = param_1;
  auVar29._8_8_ = param_2;
  auVar29._0_8_ = param_1;
  uVar32 = param_2 >> 0x30;
  if (!CARRY8((ulonglong)(0x7ffe < uVar32) - 1,(ulonglong)(0xffffffffffff8001 < uVar32 - 0x7fff))) {
    if (param_1 == 0 && param_2 == 0x8000000000000000) {
      return auVar29;
    }
    if (param_1 == 0 && param_2 == 0) {
      return auVar30;
    }
    if (param_1 == 0 && param_2 == 0x7fff000000000000) {
      return auVar43;
    }
    if (~param_2 < 0x8001000000000000 &&
        !CARRY8(~param_2 + 0x7fff000000000000,(ulonglong)(param_1 == 0))) {
      return ZEXT816(0x7fff800000000000) << 0x40;
    }
    auVar43 = FUN_18001a488(param_1,param_2,0,0x406f000000000000);
    uVar32 = (auVar43._8_8_ >> 0x30) - 0x70;
  }
  uVar34 = auVar43._8_8_;
  uVar40 = auVar43._0_8_;
  bVar31 = (uVar32 & 1) != 0;
  uVar37 = uVar40 >> 0x31 | uVar34 << 0xf | 0x8000000000000000;
  if (bVar31) {
    uVar37 = uVar40 >> 0x32 | (uVar34 & 0x1ffffffffffff) << 0xe;
  }
  lVar33 = (ulonglong)*(ushort *)(&DAT_180026698 + (uVar34 >> 0x2a & 0x7f) * 2) * 0x10000;
  uVar34 = (ulonglong)*(ushort *)(&DAT_180026698 + (uVar34 >> 0x2a & 0x7f) * 2) *
           (0xc0000000 - ((lVar33 * (uVar37 >> 0x20) >> 0x20) * lVar33 >> 0x20) & 0xffffffff) *
           0x20000 & 0xfffffffe00000000;
  auVar1._8_8_ = 0;
  auVar1._0_8_ = uVar37;
  auVar15._8_8_ = 0;
  auVar15._0_8_ = uVar34;
  uVar36 = SUB168(auVar1 * auVar15,8);
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar36;
  auVar16._8_8_ = 0;
  auVar16._0_8_ = uVar34;
  uVar38 = 0xc000000000000000 - SUB168(auVar2 * auVar16,8);
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar38;
  auVar17._8_8_ = 0;
  auVar17._0_8_ = uVar34;
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar36;
  auVar18._8_8_ = 0;
  auVar18._0_8_ = uVar38;
  uVar34 = SUB168(auVar3 * auVar17,8) << 1;
  auVar5._8_8_ = 0;
  auVar5._0_8_ = SUB168(auVar4 * auVar18,8) << 1;
  auVar19._8_8_ = 0;
  auVar19._0_8_ = uVar34;
  auVar6._8_8_ = 0;
  auVar6._0_8_ = uVar34;
  auVar20._8_8_ = 0;
  auVar20._0_8_ = 0xc000000000000000 - SUB168(auVar5 * auVar19,8);
  uVar34 = uVar40 << 0xf;
  if (bVar31) {
    uVar34 = uVar40 << 0xe;
  }
  uVar38 = SUB168(auVar6 * auVar20,8) * 2;
  auVar7._8_8_ = 0;
  auVar7._0_8_ = uVar38;
  auVar21._8_8_ = 0;
  auVar21._0_8_ = uVar34;
  uVar39 = SUB168(auVar7 * auVar21,8);
  auVar8._8_8_ = 0;
  auVar8._0_8_ = uVar38;
  auVar22._8_8_ = 0;
  auVar22._0_8_ = uVar37;
  uVar36 = SUB168(auVar8 * auVar22,8);
  uVar40 = uVar39 + uVar38 * uVar37;
  auVar9._8_8_ = 0;
  auVar9._0_8_ = uVar40;
  auVar23._8_8_ = 0;
  auVar23._0_8_ = uVar38;
  uVar41 = SUB168(auVar9 * auVar23,8);
  if (CARRY8(uVar39,uVar38 * uVar37)) {
    uVar36 = uVar36 + 1;
  }
  auVar10._8_8_ = 0;
  auVar10._0_8_ = uVar36;
  auVar24._8_8_ = 0;
  auVar24._0_8_ = uVar38;
  lVar35 = SUB168(auVar10 * auVar24,8);
  lVar33 = uVar36 * uVar38 + uVar41;
  if (CARRY8(uVar36 * uVar38,uVar41)) {
    lVar35 = lVar35 + 1;
  }
  uVar38 = 0xc000000000000000 - (lVar35 + (ulonglong)(lVar33 != 0));
  auVar11._8_8_ = 0;
  auVar11._0_8_ = -lVar33;
  auVar25._8_8_ = 0;
  auVar25._0_8_ = uVar36;
  uVar39 = SUB168(auVar11 * auVar25,8);
  auVar12._8_8_ = 0;
  auVar12._0_8_ = uVar38;
  auVar26._8_8_ = 0;
  auVar26._0_8_ = uVar40;
  uVar40 = SUB168(auVar12 * auVar26,8);
  auVar13._8_8_ = 0;
  auVar13._0_8_ = uVar38;
  auVar27._8_8_ = 0;
  auVar27._0_8_ = uVar36;
  lVar33 = SUB168(auVar13 * auVar27,8);
  uVar37 = uVar38 * uVar36 + uVar40;
  if (CARRY8(uVar38 * uVar36,uVar40)) {
    lVar33 = lVar33 + 1;
  }
  uVar40 = uVar37 + uVar39;
  if (CARRY8(uVar37,uVar39)) {
    lVar33 = lVar33 + 1;
  }
  uVar36 = lVar33 + -1 + (ulonglong)(3 < uVar40);
  uVar38 = uVar40 - 4 >> 0xd | uVar36 << 0x33;
  uVar36 = uVar36 >> 0xd;
  auVar14._8_8_ = 0;
  auVar14._0_8_ = uVar38;
  auVar28._8_8_ = 0;
  auVar28._0_8_ = uVar38;
  uVar37 = uVar38 * uVar38 + uVar38;
  uVar40 = ((SUB168(auVar14 * auVar28,8) + uVar38 * uVar36 * 2) - (uVar34 << 0x22)) + uVar36 +
           (ulonglong)CARRY8(uVar38 * uVar38,uVar38);
  lVar33 = uVar38 + uVar37;
  uVar37 = uVar36 + uVar40 + (ulonglong)CARRY8(uVar38,uVar37);
  if (lVar33 == -1) {
    uVar37 = uVar37 + 1;
  }
  uVar34 = uVar38 + -((longlong)uVar40 >> 0x3f);
  if (CARRY8(uVar38,-((longlong)uVar40 >> 0x3f))) {
    uVar36 = uVar36 + 1;
  }
  uVar32 = (uVar32 << 0x2f) + 0x1fff800000000000 & 0xffff000000000000 | uVar36 & 0xffffffffffff;
  auVar42._8_8_ = uVar32;
  auVar42._0_8_ = uVar34;
  if (lVar33 != -1 || uVar37 != 0) {
    auVar42 = FUN_18001bdf8(uVar34,uVar32,0,(uVar37 ^ uVar40) & 0x8000000000000000 | 0x1000000000000
                           );
  }
  return auVar42;
}

