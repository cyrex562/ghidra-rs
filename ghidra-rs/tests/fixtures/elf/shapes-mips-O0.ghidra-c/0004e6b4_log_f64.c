
f64 log_f64(f64 x)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  double in_f0_1;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  double dVar10;
  
                    /* Unresolved local var: i64 ix@[???]
                       Unresolved local var: i64 LO@[???]
                       Unresolved local var: i64 HI@[???]
                       Unresolved local var: compiler_rt.log.log_f64__struct_59 tmp@[???]
                       Unresolved local var: i64 iz@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 invc@[???]
                       Unresolved local var: f64 logc@[???]
                       Unresolved local var: f64 kd@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r2@[???]
                       Unresolved local var: f64 hi@[???]
                       Unresolved local var: f64 lo@[???]
                       Unresolved local var: f64 y@[???] */
  uVar2 = (uint)((ulonglong)in_f0_1 >> 0x20);
  iVar3 = SUB84(in_f0_1,0);
                    /* Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 r2@[???]
                       Unresolved local var: f64 r3@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 rhi@[???]
                       Unresolved local var: f64 hi@[???]
                       Unresolved local var: f64 rlo@[???]
                       Unresolved local var: f64 lo@[???] */
  if (uVar2 + 0xc0120000 >> 8 < 0x309) {
    if (iVar3 == 0 && uVar2 == 0x3ff00000) {
      return 0.0;
    }
    dVar5 = in_f0_1 + -1.0;
    dVar7 = dVar5 * dVar5;
    dVar6 = dVar5 * dVar7;
    dVar9 = (dVar5 * 134217728.0 + dVar5) - dVar5 * 134217728.0;
    dVar8 = dVar9 * dVar9 * -0.5 + dVar5;
    return (f64)(dVar8 + dVar6 * (dVar6 * (dVar6 * (dVar6 * -0.08328363062289341 +
                                                   dVar7 * 0.09181994006195467 +
                                                   dVar5 * -0.10000486757818193 +
                                                   0.11110712032936046) +
                                          dVar7 * -0.12499997863982555 +
                                          dVar5 * 0.14285715076560868 + -0.16666666669929706) +
                                 dVar7 * 0.19999999999320328 +
                                 dVar5 * -0.24999999999998432 + 0.3333333333333352) +
                         (dVar5 + dVar9) * (dVar5 - dVar9) * -0.5 +
                         dVar9 * dVar9 * -0.5 + (dVar5 - dVar8));
  }
  if (uVar2 + 0x80100000 >> 0x15 < 0x401) {
    if (in_f0_1 == 0.0) {
      return (f64)(-1.0 / (in_f0_1 * in_f0_1));
    }
    if (iVar3 == 0 && uVar2 == 0x7ff00000) {
      return (f64)in_f0_1;
    }
    if (((longlong)in_f0_1 < 0) || ((uVar2 & 0x7ff00000) == 0x7ff00000)) {
      return (f64)((in_f0_1 - in_f0_1) / 0.0);
    }
    iVar3 = SUB84(in_f0_1 * 4503599627370496.0,0);
    uVar2 = (int)((ulonglong)(in_f0_1 * 4503599627370496.0) >> 0x20) + 0xfcc00000;
  }
  uVar1 = uVar2 + 0xc01a0000;
  uVar4 = uVar1 >> 9 & 0x7f0;
  dVar7 = *(double *)(__anon_973088996 + uVar4);
  dVar5 = ((double)CONCAT44(uVar2 - (uVar1 & 0xfff00000),iVar3) -
          *(double *)(__anon_973089641 + uVar4)) - *(double *)(__anon_973089641 + uVar4 + 8);
  dVar10 = dVar7 * dVar5;
  dVar6 = (double)((int)uVar1 >> 0x14) * 0.6931471805598903 +
          *(double *)(__anon_973088996 + uVar4 + 8);
  dVar9 = dVar10 * dVar10;
  dVar8 = dVar7 * dVar5 + dVar6;
  return (f64)(dVar8 + dVar10 * dVar9 *
                       (dVar9 * (dVar10 * -0.16667054827627667 + 0.20000304511814496) +
                       dVar10 * -0.2499999999622955 + 0.33333333331825593) +
                       dVar9 * -0.5000000000000001 +
                       (double)((int)uVar1 >> 0x14) * 5.497923018708371e-14 +
                       dVar7 * dVar5 + (dVar6 - dVar8));
}

