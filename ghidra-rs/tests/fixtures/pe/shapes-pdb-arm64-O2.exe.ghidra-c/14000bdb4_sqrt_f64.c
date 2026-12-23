
double sqrt_f64(double param_1)

{
  ulonglong uVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  ulonglong uVar8;
  longlong lVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  double dVar12;
  ulonglong uVar13;
  
  uVar8 = (ulonglong)param_1 >> 0x34;
  if (uVar8 - 0x7ff < 0xfffffffffffff802) {
    if (param_1 == 0.0) {
      return param_1;
    }
    if (param_1 == INFINITY) {
      return INFINITY;
    }
    if (0x7ff0000000000000 < (ulonglong)param_1) {
      return (param_1 - param_1) / 0.0;
    }
    param_1 = param_1 * 4503599627370496.0;
    uVar8 = ((ulonglong)param_1 >> 0x34) - 0x34;
  }
  uVar1 = (longlong)param_1 << 0xb | 0x8000000000000000;
  if ((uVar8 & 1) != 0) {
    uVar1 = ((ulonglong)param_1 & 0x1fffffffffffff) << 10;
  }
  lVar9 = (ulonglong)*(ushort *)(&DAT_140026808 + ((ulonglong)param_1 >> 0x2e & 0x7f) * 2) * 0x10000
  ;
  uVar11 = (uVar1 >> 0x20) * lVar9 >> 0x20;
  uVar13 = 0xc0000000 - (uVar11 * lVar9 >> 0x20);
  uVar10 = lVar9 * (uVar13 & 0xffffffff) >> 0x1f & 0xfffffffe;
  uVar10 = uVar10 * (0xc0000000 -
                     ((uVar11 * (uVar13 & 0xffffffff) >> 0x1f & 0xfffffffe) * uVar10 >> 0x20) &
                    0xffffffff) * 2 & 0xfffffffe00000000;
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar10;
  auVar5._8_8_ = 0;
  auVar5._0_8_ = uVar1;
  uVar11 = SUB168(auVar2 * auVar5,8);
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar11;
  auVar6._8_8_ = 0;
  auVar6._0_8_ = uVar10;
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar11;
  auVar7._8_8_ = 0;
  auVar7._0_8_ = 0xc000000000000000 - SUB168(auVar3 * auVar6,8);
  uVar11 = SUB168(auVar4 * auVar7,8) - 2U >> 9;
  uVar10 = (uVar11 * uVar11 - (uVar1 << 0x2a)) + uVar11;
  uVar1 = uVar11 + uVar10 + 1;
  dVar12 = (double)((uVar8 << 0x33) + 0x1ff8000000000000 & 0xfff0000000000000 |
                   uVar11 - ((longlong)uVar10 >> 0x3f) & 0xfffffffffffff);
  if (uVar1 != 0) {
    dVar12 = dVar12 + (double)((uVar1 ^ uVar10) & 0x8000000000000000 | 0x10000000000000);
  }
  return dVar12;
}

