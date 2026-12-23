
undefined1  [16] FUN_140011494(undefined1 param_1 [16])

{
  ulonglong uVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  ulonglong uVar6;
  double dVar7;
  undefined8 uVar8;
  double dVar9;
  double dVar10;
  double dVar11;
  double dVar12;
  double dVar13;
  
  uVar8 = param_1._8_8_;
  dVar11 = param_1._0_8_;
  if ((longlong)dVar11 + 0xc012000000000000U >> 0x28 < 0x309) {
    if (dVar11 == 1.0) {
      return ZEXT816(0);
    }
    dVar11 = dVar11 + -1.0;
    dVar9 = dVar11 * dVar11;
    dVar12 = dVar11 * dVar9;
    dVar7 = (dVar11 + dVar11 * 134217728.0) - dVar11 * 134217728.0;
    dVar10 = dVar7 * dVar7 * -0.5;
    dVar13 = dVar11 + dVar10;
    auVar5._8_8_ = 0;
    auVar5._0_8_ = dVar13 + dVar12 * (dVar11 * -0.24999999999998432 + 0.3333333333333352 +
                                      dVar9 * 0.19999999999320328 +
                                     dVar12 * (dVar11 * 0.14285715076560868 + -0.16666666669929706 +
                                               dVar9 * -0.12499997863982555 +
                                              dVar12 * (dVar11 * -0.10000486757818193 +
                                                        0.11110712032936046 +
                                                        dVar9 * 0.09181994006195467 +
                                                       dVar12 * -0.08328363062289341))) +
                            dVar10 + (dVar11 - dVar13) + (dVar11 + dVar7) * (dVar11 - dVar7) * -0.5;
    return auVar5;
  }
  if ((longlong)dVar11 + 0x8010000000000000U >> 0x35 < 0x401) {
    if (dVar11 == 0.0) {
      auVar3._8_8_ = 0;
      auVar3._0_8_ = -1.0 / (dVar11 * dVar11);
      return auVar3;
    }
    if (dVar11 == INFINITY) goto LAB_1400115a8;
    if (((longlong)dVar11 < 0) || (((ulonglong)dVar11 & 0x7ff0000000000000) == 0x7ff0000000000000))
    {
      auVar4._8_8_ = 0;
      auVar4._0_8_ = (dVar11 - dVar11) / 0.0;
      return auVar4;
    }
    dVar11 = (double)((longlong)(dVar11 * 4503599627370496.0) + -0x340000000000000);
  }
  uVar1 = (longlong)dVar11 + 0xc01a000000000000;
  uVar6 = uVar1 >> 0x29 & 0x7f0;
  dVar10 = (double)(int)((longlong)uVar1 >> 0x34);
  dVar9 = *(double *)(&DAT_140028a40 + uVar6) + dVar10 * 0.6931471805598903;
  dVar7 = *(double *)(&DAT_140028a38 + uVar6) *
          (((double)((longlong)dVar11 - (uVar1 & 0xfff0000000000000)) -
           *(double *)(&DAT_140029238 + uVar6)) - *(double *)(&DAT_140029240 + uVar6));
  dVar11 = dVar9 + dVar7;
  dVar13 = dVar7 * dVar7;
  dVar11 = dVar11 + dVar10 * 5.497923018708371e-14 + dVar7 + (dVar9 - dVar11) +
                    dVar13 * -0.5000000000000001 +
                    dVar7 * dVar13 *
                    (dVar7 * -0.2499999999622955 + 0.33333333331825593 +
                    dVar13 * (dVar7 * -0.16667054827627667 + 0.20000304511814496));
  uVar8 = 0;
LAB_1400115a8:
  auVar2._8_8_ = uVar8;
  auVar2._0_8_ = dVar11;
  return auVar2;
}

