
/* WARNING: Unknown calling convention */

f64 log_f64(f64 x)

{
  uint uVar1;
  int iVar2;
  double *pdVar3;
  double *pdVar4;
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
  uVar1 = (uint)((ulonglong)x >> 0x20);
                    /* Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 rhi@[???]
                       Unresolved local var: f64 r2@[???]
                       Unresolved local var: f64 r3@[???]
                       Unresolved local var: f64 hi@[???]
                       Unresolved local var: f64 rlo@[???]
                       Unresolved local var: f64 lo@[???] */
  if (uVar1 + 0xc0120000 < 0x30900) {
    if (x == 1.0) {
      return 0.0;
    }
    dVar6 = (double)x + -1.0;
    dVar7 = (dVar6 + dVar6 * DAT_0003d790) - dVar6 * DAT_0003d790;
    dVar8 = dVar6 * dVar6;
    dVar10 = dVar6 * dVar8;
    dVar9 = dVar7 * dVar7 * -0.5;
    dVar11 = dVar6 + dVar9;
    return (f64)(dVar11 + dVar9 + (dVar6 - dVar11) + (dVar6 + dVar7) * (dVar6 - dVar7) * -0.5 +
                          dVar10 * (DAT_0003d7d8 + dVar6 * DAT_0003d7d0 + dVar8 * DAT_0003d7e0 +
                                   dVar10 * (DAT_0003d7b8 + dVar6 * DAT_0003d7b0 +
                                             dVar8 * DAT_0003d7c8 +
                                            dVar10 * (DAT_0003d7a0 + dVar6 * DAT_0003d798 +
                                                      dVar8 * DAT_0003d7a8 + dVar10 * DAT_0003d7c0))
                                   ));
  }
  if (uVar1 + 0x80100000 < 0x80200000) {
    in_fpscr = in_fpscr & 0xfffffff;
    if ((double)x == 0.0) {
      return (f64)(-1.0 / ((double)x * (double)x));
    }
    if (x == INFINITY) {
      return INFINITY;
    }
    if (((longlong)x < 0) || ((uVar1 & 0x7ff00000) == 0x7ff00000)) {
      return (f64)(((double)x - (double)x) / 0.0);
    }
    x = (f64)CONCAT44((int)((ulonglong)((double)x * DAT_0003d750) >> 0x20) + -0x3400000,
                      SUB84((double)x * DAT_0003d750,0));
  }
  iVar2 = (int)((ulonglong)x >> 0x20);
  uVar1 = iVar2 + 0xc01a0000;
  uVar5 = (uVar1 & 0xfffff) >> 0xd;
  pdVar4 = (double *)(DAT_0003d7e8 + 0x3d5a4 + uVar5 * 0x10);
  pdVar3 = (double *)(DAT_0003d7ec + 0x3d5e0 + uVar5 * 0x10);
  dVar7 = (double)VectorSignedToFloat((int)uVar1 >> 0x14,(byte)(in_fpscr >> 0x16) & 3);
  dVar10 = pdVar3[1] + dVar7 * DAT_0003d758;
  dVar6 = *pdVar3 * (((double)(((ulonglong)(iVar2 - (uVar1 & 0xfff00000)) << 0x20) +
                              ((ulonglong)x & 0xffffffff)) - *pdVar4) - pdVar4[1]);
  dVar8 = dVar10 + dVar6;
  dVar9 = dVar6 * dVar6;
  return (f64)(dVar8 + dVar6 + (dVar10 - dVar8) + dVar7 * DAT_0003d780 + dVar9 * DAT_0003d788 +
                       dVar6 * dVar9 *
                       (DAT_0003d778 + dVar6 * DAT_0003d770 +
                       dVar9 * (DAT_0003d768 + dVar6 * DAT_0003d760)));
}

