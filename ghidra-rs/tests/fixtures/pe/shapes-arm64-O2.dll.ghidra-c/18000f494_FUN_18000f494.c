
undefined1  [16] FUN_18000f494(undefined1 param_1 [16])

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  int iVar4;
  int iVar5;
  double dVar6;
  double dVar7;
  undefined8 uVar8;
  double dVar9;
  double dVar10;
  double dVar11;
  double dVar12;
  double dVar13;
  
  uVar8 = param_1._8_8_;
  dVar6 = param_1._0_8_;
  if ((longlong)dVar6 < 0x10000000000000) {
    if (dVar6 != 0.0) {
      if ((longlong)dVar6 < 0) {
        auVar3._8_8_ = 0;
        auVar3._0_8_ = (dVar6 - dVar6) / 0.0;
        return auVar3;
      }
      iVar4 = -0x435;
      iVar5 = (int)((ulonglong)(dVar6 * 18014398509481984.0) >> 0x20);
      goto LAB_18000f518;
    }
    uVar8 = 0;
    dVar7 = -1.0 / (dVar6 * dVar6);
  }
  else {
    dVar7 = dVar6;
    if ((ulonglong)dVar6 >> 0x34 < 0x7ff) {
      iVar5 = param_1._4_4_;
      iVar4 = -0x3ff;
      if ((ulonglong)dVar6 >> 0x20 == 0x3ff00000) {
        dVar7 = 0.0;
        uVar8 = 0;
        if (((ulonglong)dVar6 & 0xffffffff) == 0) goto LAB_18000f4c0;
      }
LAB_18000f518:
      dVar7 = (double)((ulonglong)dVar6 & 0xffffffff |
                      (ulonglong)((iVar5 + 0x95f62U & 0xfffff) + 0x3fe6a09e) << 0x20) + -1.0;
      dVar9 = dVar7 / (dVar7 + 2.0);
      dVar10 = dVar9 * dVar9;
      dVar12 = dVar10 * dVar10;
      dVar11 = dVar7 * dVar7 * 0.5;
      dVar6 = (double)((ulonglong)(dVar7 - dVar11) & 0xffffffff00000000);
      dVar13 = (double)(int)(iVar4 + (iVar5 + 0x95f62U >> 0x14));
      dVar7 = ((dVar7 - dVar6) - dVar11) +
              dVar9 * (dVar11 + dVar12 * ((dVar12 * 0.15313837699209373 + 0.22222198432149784) *
                                          dVar12 + 0.3999999999940942) +
                                dVar10 * (((dVar12 * 0.14798198605116586 + 0.1818357216161805) *
                                           dVar12 + 0.2857142874366239) * dVar12 +
                                         0.6666666666666735));
      dVar9 = dVar6 * 1.4426950407214463 + dVar13;
      auVar2._8_8_ = 0;
      auVar2._0_8_ = dVar9 + dVar6 * 1.4426950407214463 + (dVar13 - dVar9) +
                             dVar7 * 1.4426950407214463 + (dVar7 + dVar6) * 1.6751713164886512e-10;
      return auVar2;
    }
  }
LAB_18000f4c0:
  auVar1._8_8_ = uVar8;
  auVar1._0_8_ = dVar7;
  return auVar1;
}

