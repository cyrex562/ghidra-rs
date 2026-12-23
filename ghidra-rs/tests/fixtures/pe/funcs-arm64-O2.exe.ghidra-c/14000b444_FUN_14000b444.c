
undefined1  [16] FUN_14000b444(undefined1 param_1 [16])

{
  ulonglong uVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  ulonglong uVar10;
  longlong lVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  double dVar14;
  ulonglong uVar15;
  undefined8 uVar16;
  
  uVar16 = param_1._8_8_;
  dVar14 = param_1._0_8_;
  uVar10 = (ulonglong)dVar14 >> 0x34;
  if (uVar10 - 0x7ff < 0xfffffffffffff802) {
    if ((dVar14 == 0.0) || (dVar14 == INFINITY)) goto LAB_14000b528;
    if (0x7ff0000000000000 < (ulonglong)dVar14) {
      auVar9._8_8_ = 0;
      auVar9._0_8_ = (dVar14 - dVar14) / 0.0;
      return auVar9;
    }
    dVar14 = dVar14 * 4503599627370496.0;
    uVar10 = ((ulonglong)dVar14 >> 0x34) - 0x34;
  }
  uVar1 = (longlong)dVar14 << 0xb | 0x8000000000000000;
  if ((uVar10 & 1) != 0) {
    uVar1 = ((ulonglong)dVar14 & 0x1fffffffffffff) << 10;
  }
  lVar11 = (ulonglong)*(ushort *)(&DAT_140026788 + ((ulonglong)dVar14 >> 0x2e & 0x7f) * 2) * 0x10000
  ;
  uVar13 = (uVar1 >> 0x20) * lVar11 >> 0x20;
  uVar15 = 0xc0000000 - (uVar13 * lVar11 >> 0x20);
  uVar12 = lVar11 * (uVar15 & 0xffffffff) >> 0x1f & 0xfffffffe;
  uVar12 = uVar12 * (0xc0000000 -
                     ((uVar13 * (uVar15 & 0xffffffff) >> 0x1f & 0xfffffffe) * uVar12 >> 0x20) &
                    0xffffffff) * 2 & 0xfffffffe00000000;
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar12;
  auVar5._8_8_ = 0;
  auVar5._0_8_ = uVar1;
  uVar13 = SUB168(auVar2 * auVar5,8);
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar13;
  auVar6._8_8_ = 0;
  auVar6._0_8_ = uVar12;
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar13;
  auVar7._8_8_ = 0;
  auVar7._0_8_ = 0xc000000000000000 - SUB168(auVar3 * auVar6,8);
  uVar13 = SUB168(auVar4 * auVar7,8) - 2U >> 9;
  uVar12 = (uVar13 * uVar13 - (uVar1 << 0x2a)) + uVar13;
  uVar1 = uVar13 + uVar12 + 1;
  dVar14 = (double)((uVar10 << 0x33) + 0x1ff8000000000000 & 0xfff0000000000000 |
                   uVar13 - ((longlong)uVar12 >> 0x3f) & 0xfffffffffffff);
  uVar16 = 0;
  if (uVar1 != 0) {
    dVar14 = dVar14 + (double)((uVar1 ^ uVar12) & 0x8000000000000000 | 0x10000000000000);
    uVar16 = 0;
  }
LAB_14000b528:
  auVar8._8_8_ = uVar16;
  auVar8._0_8_ = dVar14;
  return auVar8;
}

