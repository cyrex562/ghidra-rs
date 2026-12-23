
double __cdecl sqrt(double param_1)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  double dVar13;
  
  uVar12 = (ulonglong)param_1 >> 0x34;
  if ((uint)((ulonglong)param_1 >> 0x34) - 0x7ff < 0xfffff802) {
    if (param_1 == INFINITY || param_1 == 0.0) {
      return param_1;
    }
    if (0x7ff0000000000000 < (ulonglong)param_1) {
      return (param_1 - param_1) / 0.0;
    }
    param_1 = param_1 * 4503599627370496.0;
    uVar12 = ((ulonglong)param_1 >> 0x34) - 0x34;
  }
  uVar8 = (longlong)param_1 << 0xb | 0x8000000000000000;
  if ((uVar12 & 1) != 0) {
    uVar8 = ((ulonglong)param_1 & 0x1fffffffffffff) << 10;
  }
  lVar7 = (ulonglong)
          *(ushort *)(&DAT_14005a5d8 + (ulonglong)((uint)((ulonglong)param_1 >> 0x2e) & 0x7f) * 2) *
          0x10000;
  uVar9 = (uVar8 >> 0x20) * lVar7 >> 0x20;
  uVar11 = (ulonglong)(0xc0000000 - (int)(uVar9 * lVar7 >> 0x20));
  uVar10 = (ulonglong)((uint)(lVar7 * uVar11 >> 0x1f) & 0xfffffffe);
  uVar10 = (0xc0000000 - (int)(((uint)(uVar9 * uVar11 >> 0x1f) & 0xfffffffe) * uVar10 >> 0x20)) *
           uVar10 * 2 & 0xfffffffe00000000;
  auVar1._8_8_ = 0;
  auVar1._0_8_ = uVar10;
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar8;
  uVar9 = SUB168(auVar1 * auVar4,8);
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar9;
  auVar5._8_8_ = 0;
  auVar5._0_8_ = uVar10;
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar9;
  auVar6._8_8_ = 0;
  auVar6._0_8_ = 0xc000000000000000 - SUB168(auVar2 * auVar5,8);
  uVar10 = SUB168(auVar3 * auVar6,8) - 2U >> 9;
  uVar8 = (uVar10 * uVar10 - (uVar8 << 0x2a)) + uVar10;
  dVar13 = (double)((uVar12 << 0x33) + 0x1ff8000000000000 & 0xfff0000000000000 |
                   uVar10 - ((longlong)uVar8 >> 0x3f) & 0xfffffffffffff);
  uVar12 = uVar10 + uVar8 + 1;
  if (uVar12 != 0) {
    dVar13 = dVar13 + (double)(((uVar12 ^ uVar8) & 0x8000000000000000) + 0x10000000000000);
  }
  return dVar13;
}

