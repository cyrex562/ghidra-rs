
/* WARNING: Unknown calling convention */

f64 log10_f64(f64 x_)

{
  double dVar1;
  int iVar2;
  int iVar3;
  uint in_fpscr;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  
                    /* Unresolved local var: f64 x@[???]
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
                       Unresolved local var: u64 ix@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: f64 f@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 hfsq@[???]
                       Unresolved local var: f64 hi@[???]
                       Unresolved local var: u64 hii@[???]
                       Unresolved local var: f64 t2@[???]
                       Unresolved local var: f64 R@[???]
                       Unresolved local var: f64 lo@[???]
                       Unresolved local var: f64 dk@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: f64 val_hi@[???]
                       Unresolved local var: f64 ww@[???]
                       Unresolved local var: f64 val_lo@[???] */
  iVar2 = (int)((ulonglong)x_ >> 0x20);
  if (((longlong)x_ < 0) || ((ulonglong)x_ < 0x10000000000000)) {
    in_fpscr = in_fpscr & 0xfffffff;
    if ((double)x_ == 0.0) {
      return (f64)(-1.0 / ((double)x_ * (double)x_));
    }
    if ((longlong)x_ < 0) {
      return (f64)(((double)x_ - (double)x_) / 0.0);
    }
    iVar3 = -0x435;
    iVar2 = (int)((ulonglong)((double)x_ * 18014398509481984.0) >> 0x20);
  }
  else {
    if (0x7fefffffffffffff < (ulonglong)x_) {
      return x_;
    }
    iVar3 = -0x3ff;
    if ((iVar2 == 0x3ff00000) && (SUB84(x_,0) == 0)) {
      return 0.0;
    }
  }
  dVar4 = (double)(((ulonglong)((iVar2 + 0x95f62U & 0xfffff) + 0x3fe6a09e) << 0x20) +
                  ((ulonglong)x_ & 0xffffffff)) + -1.0;
  dVar5 = dVar4 / (dVar4 + 2.0);
  dVar6 = dVar5 * dVar5;
  dVar7 = dVar6 * dVar6;
  dVar8 = dVar4 * dVar4 * 0.5;
  dVar1 = (double)((ulonglong)(dVar4 - dVar8) & 0xffffffff00000000);
  dVar4 = ((dVar4 - dVar1) - dVar8) +
          dVar5 * (dVar8 + dVar6 * (dVar7 * (dVar7 * (dVar7 * 0.14798198605116586 +
                                                     0.1818357216161805) + 0.2857142874366239) +
                                   0.6666666666666735) +
                           dVar7 * (dVar7 * (dVar7 * 0.15313837699209373 + 0.22222198432149784) +
                                   0.3999999999940942));
  dVar6 = (double)VectorSignedToFloat(iVar3 + (iVar2 + 0x95f62U >> 0x14),
                                      (byte)(in_fpscr >> 0x16) & 3);
  dVar5 = dVar6 * 0.30102999566361177 + dVar1 * 0.4342944818781689;
  return (f64)(dVar5 + dVar1 * 0.4342944818781689 + (dVar6 * 0.30102999566361177 - dVar5) +
                       (dVar4 + dVar1) * 2.5082946711645275e-11 + dVar6 * 3.694239077158931e-13 +
                       dVar4 * 0.4342944818781689);
}

