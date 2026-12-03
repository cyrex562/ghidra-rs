
/* WARNING: Unknown calling convention */

f64 log_f64(f64 x)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  uint in_fpscr;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  double dVar10;
  double dVar11;
  
                    /* Unresolved local var: i64 ix@[???]
                       Unresolved local var: i64 LO@[???]
                       Unresolved local var: i64 HI@[???]
                       Unresolved local var: compiler_rt.log.log_f64__struct_68 tmp@[???]
                       Unresolved local var: i64 iz@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 invc@[???]
                       Unresolved local var: f64 logc@[???]
                       Unresolved local var: f64 kd@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hi@[???]
                       Unresolved local var: f64 lo@[???]
                       Unresolved local var: f64 r2@[???]
                       Unresolved local var: f64 y@[???] */
  uVar3 = (uint)((ulonglong)x >> 0x20);
                    /* Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 rhi@[???]
                       Unresolved local var: f64 r2@[???]
                       Unresolved local var: f64 r3@[???]
                       Unresolved local var: f64 hi@[???]
                       Unresolved local var: f64 rlo@[???]
                       Unresolved local var: f64 lo@[???] */
  if (uVar3 + 0xc0120000 < 0x30900) {
    if (x == 1.0) {
      return 0.0;
    }
    dVar6 = (double)x + -1.0;
    dVar7 = (dVar6 + dVar6 * 134217728.0) - dVar6 * 134217728.0;
    dVar8 = dVar6 * dVar6;
    dVar10 = dVar6 * dVar8;
    dVar9 = dVar7 * dVar7 * -0.5;
    dVar11 = dVar6 + dVar9;
    return (f64)(dVar11 + dVar9 + (dVar6 - dVar11) + (dVar6 + dVar7) * (dVar6 - dVar7) * -0.5 +
                          dVar10 * (dVar6 * -0.24999999999998432 + 0.3333333333333352 +
                                    dVar8 * 0.19999999999320328 +
                                   dVar10 * (dVar6 * 0.14285715076560868 + -0.16666666669929706 +
                                             dVar8 * -0.12499997863982555 +
                                            dVar10 * (dVar6 * -0.10000486757818193 +
                                                      0.11110712032936046 +
                                                      dVar8 * 0.09181994006195467 +
                                                     dVar10 * -0.08328363062289341))));
  }
  if (uVar3 + 0x80100000 < 0x80200000) {
    in_fpscr = in_fpscr & 0xfffffff;
    if ((double)x == 0.0) {
      return (f64)(-1.0 / ((double)x * (double)x));
    }
    if (x == INFINITY) {
      return INFINITY;
    }
    if (((longlong)x < 0) || ((uVar3 & 0x7ff00000) == 0x7ff00000)) {
      return (f64)(((double)x - (double)x) / 0.0);
    }
    x = (f64)CONCAT44((int)((ulonglong)((double)x * 4503599627370496.0) >> 0x20) + -0x3400000,
                      SUB84((double)x * 4503599627370496.0,0));
  }
  iVar4 = (int)((ulonglong)x >> 0x20);
  uVar3 = iVar4 + 0xc01a0000;
  uVar5 = (uVar3 & 0xfffff) >> 0xd;
  iVar1 = uVar5 * 0x10;
  iVar2 = uVar5 * 0x10;
  dVar7 = (double)VectorSignedToFloat((int)uVar3 >> 0x14,(byte)(in_fpscr >> 0x16) & 3);
  dVar10 = *(double *)(__anon_1006642956 + iVar2 + 8) + dVar7 * 0.6931471805598903;
  dVar6 = *(double *)(__anon_1006642956 + iVar2) *
          (((double)(((ulonglong)(iVar4 - (uVar3 & 0xfff00000)) << 0x20) +
                    ((ulonglong)x & 0xffffffff)) - *(double *)(__anon_1006643601 + iVar1)) -
          *(double *)(__anon_1006643601 + iVar1 + 8));
  dVar8 = dVar10 + dVar6;
  dVar9 = dVar6 * dVar6;
  return (f64)(dVar8 + dVar6 + (dVar10 - dVar8) + dVar7 * 5.497923018708371e-14 +
                       dVar9 * -0.5000000000000001 +
                       dVar6 * dVar9 *
                       (dVar6 * -0.2499999999622955 + 0.33333333331825593 +
                       dVar9 * (dVar6 * -0.16667054827627667 + 0.20000304511814496)));
}

