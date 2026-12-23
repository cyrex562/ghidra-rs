
undefined1  [16] FUN_18001494c(undefined1 param_1 [16])

{
  longlong lVar1;
  int iVar2;
  uint uVar3;
  double dVar4;
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  double dVar7;
  
  dVar4 = param_1._0_8_;
  if (NAN(dVar4)) {
    dVar7 = NAN;
  }
  else {
    uVar3 = param_1._4_4_ & 0x7fffffff;
    if (uVar3 < 0x408ff000) {
      if (0x3c8 < uVar3 >> 0x14) {
LAB_180014a3c:
        iVar2 = SUB84(dVar4 + 26388279066624.0,0) + 0x80;
        lVar1 = (ulonglong)(iVar2 * 2 & 0x1fe) * 8;
        dVar4 = (dVar4 - (dVar4 + 26388279066624.0 + -26388279066624.0)) -
                *(double *)(&DAT_18002a940 + lVar1);
        auVar6._0_8_ = *(double *)(&DAT_18002a938 + lVar1) +
                       *(double *)(&DAT_18002a938 + lVar1) * dVar4 *
                       (dVar4 * (dVar4 * (dVar4 * (dVar4 * 0.0013333559164630223 +
                                                  0.009618129842126066) + 0.0555041086648214) +
                                0.2402265069591) + 0.6931471805599453);
        auVar6._8_8_ = 0;
        auVar6 = FUN_180008948(auVar6,iVar2 >> 8);
        return auVar6;
      }
      dVar7 = dVar4 + 1.0;
    }
    else if (((longlong)dVar4 < 0) || (uVar3 < 0x40900000)) {
      if (uVar3 >> 0x14 < 0x7ff) {
        if ((-1 < (longlong)dVar4) || (dVar7 = 0.0, -1075.0 < dVar4)) goto LAB_180014a3c;
      }
      else {
        dVar7 = -1.0 / dVar4;
      }
    }
    else {
      dVar7 = dVar4 * 8.98846567431158e+307;
    }
  }
  auVar5._8_8_ = 0;
  auVar5._0_8_ = dVar7;
  return auVar5;
}

