
undefined1  [16] FUN_180015164(undefined1 param_1 [16])

{
  int iVar1;
  uint uVar2;
  ulonglong uVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  
  dVar8 = param_1._0_8_;
  if (NAN(dVar8)) {
LAB_1800151a0:
    dVar6 = dVar8;
  }
  else {
    uVar3 = (ulonglong)dVar8 >> 0x20 & 0x7fffffff;
    if (uVar3 < 0x4086232b) {
      if (0x3fd62e42 < uVar3) {
        if (0x3ff0a2b2 < uVar3) goto LAB_180015248;
        iVar1 = param_1._4_4_ >> 0x1f;
        uVar2 = (-iVar1 ^ 1U) + iVar1;
        goto LAB_180015268;
      }
      if (uVar3 < 0x3e300001) {
        dVar6 = dVar8 + 1.0;
        goto LAB_180015330;
      }
      uVar2 = 0;
      dVar7 = 0.0;
      dVar6 = dVar8;
    }
    else {
      if (0x7ff00000 < uVar3) goto LAB_1800151a0;
      if (709.782712893384 < dVar8) {
        dVar6 = dVar8 * 8.98846567431158e+307;
        goto LAB_180015330;
      }
      if ((dVar8 < -708.3964185322641) && (dVar6 = 0.0, dVar8 < -745.1332191019411))
      goto LAB_180015330;
LAB_180015248:
      uVar2 = (uint)(dVar8 * 1.4426950408889634 +
                    *(double *)(&DAT_18002c1b8 + ((longlong)dVar8 >> 0x3f) * -8));
LAB_180015268:
      dVar7 = (double)(int)uVar2 * 1.9082149292705877e-10;
      dVar6 = dVar8 + (double)(int)uVar2 * -0.6931471803691238;
      dVar8 = dVar6 - dVar7;
    }
    dVar9 = dVar8 * dVar8;
    dVar9 = dVar8 - dVar9 * (dVar9 * (dVar9 * (dVar9 * (dVar9 * 4.1381367970572385e-08 +
                                                       -1.6533902205465252e-06) +
                                              6.613756321437934e-05) + -0.0027777777777015593) +
                            0.16666666666666602);
    dVar6 = dVar6 + ((dVar8 * dVar9) / (2.0 - dVar9) - dVar7) + 1.0;
    if (uVar2 != 0) {
      auVar4._8_8_ = 0;
      auVar4._0_8_ = dVar6;
      auVar4 = FUN_180008948(auVar4,uVar2);
      return auVar4;
    }
  }
LAB_180015330:
  auVar5._8_8_ = 0;
  auVar5._0_8_ = dVar6;
  return auVar5;
}

