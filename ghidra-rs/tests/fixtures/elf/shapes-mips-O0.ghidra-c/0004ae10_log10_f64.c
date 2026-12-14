
f64 log10_f64(f64 x_)

{
  int iVar1;
  uint uVar2;
  f64 in_f0_1;
  double dVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  
                    /* Unresolved local var: u64 ix@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f64 x@[???]
                       Unresolved local var: f64 ivln10hi@[???]
                       Unresolved local var: f64 ivln10lo@[???]
                       Unresolved local var: f64 log10_2hi@[???]
                       Unresolved local var: f64 log10_2lo@[???]
                       Unresolved local var: f64 Lg1@[???]
                       Unresolved local var: f64 Lg2@[???]
                       Unresolved local var: f64 Lg3@[???]
                       Unresolved local var: f64 Lg4@[???]
                       Unresolved local var: f64 Lg5@[???]
                       Unresolved local var: f64 Lg6@[???]
                       Unresolved local var: f64 Lg7@[???]
                       Unresolved local var: u64 hii@[???]
                       Unresolved local var: f64 f@[???]
                       Unresolved local var: f64 dk@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 hfsq@[???]
                       Unresolved local var: f64 t2@[???]
                       Unresolved local var: f64 hi@[???]
                       Unresolved local var: f64 R@[???]
                       Unresolved local var: f64 lo@[???]
                       Unresolved local var: f64 val_hi@[???]
                       Unresolved local var: f64 ww@[???]
                       Unresolved local var: f64 val_lo@[???] */
  uVar2 = (uint)((ulonglong)in_f0_1 >> 0x20);
  if (((longlong)in_f0_1 < 0) || (uVar2 >> 0x14 == 0)) {
    if ((double)in_f0_1 == 0.0) {
      return (f64)(-1.0 / ((double)in_f0_1 * (double)in_f0_1));
    }
    if ((longlong)in_f0_1 < 0) {
      return (f64)(((double)in_f0_1 - (double)in_f0_1) / 0.0);
    }
    iVar1 = -0x435;
    uVar2 = (uint)((ulonglong)((double)in_f0_1 * 18014398509481984.0) >> 0x20);
  }
  else {
    if (0x7fe < uVar2 >> 0x14) {
      return in_f0_1;
    }
    iVar1 = -0x3ff;
    if ((uVar2 == 0x3ff00000) && (uVar2 = 0x3ff00000, SUB84(in_f0_1,0) == 0)) {
      return 0.0;
    }
  }
  dVar3 = (double)CONCAT44((uVar2 + 0x95f62 & 0xfffff) + 0x3fe6a09e,SUB84(in_f0_1,0)) + -1.0;
  dVar7 = (double)(int)(iVar1 + (uVar2 + 0x95f62 >> 0x14));
  dVar4 = dVar3 / (dVar3 + 2.0);
  dVar8 = dVar4 * dVar4;
  dVar9 = dVar8 * dVar8;
  dVar6 = dVar3 * dVar3 * 0.5;
  dVar5 = (double)((ulonglong)(dVar3 - dVar6) & 0xffffffff00000000);
  dVar3 = dVar4 * (dVar3 * dVar3 * 0.5 +
                  dVar9 * (dVar9 * (dVar9 * 0.15313837699209373 + 0.22222198432149784) +
                          0.3999999999940942) +
                  dVar8 * (dVar9 * (dVar9 * (dVar9 * 0.14798198605116586 + 0.1818357216161805) +
                                   0.2857142874366239) + 0.6666666666666735)) +
          ((dVar3 - dVar5) - dVar6);
  dVar4 = dVar7 * 0.30102999566361177 + dVar5 * 0.4342944818781689;
  return (f64)(dVar4 + dVar5 * 0.4342944818781689 + (dVar7 * 0.30102999566361177 - dVar4) +
                       dVar3 * 0.4342944818781689 +
                       dVar7 * 3.694239077158931e-13 + (dVar3 + dVar5) * 2.5082946711645275e-11);
}

