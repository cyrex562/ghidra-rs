
/* WARNING: Unknown calling convention */

f64 exp_f64(f64 x_)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint in_fpscr;
  f64 fVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  
                    /* Unresolved local var: f64 x@[???]
                       Unresolved local var: f64 ln2hi@[???]
                       Unresolved local var: f64 ln2lo@[???]
                       Unresolved local var: f64 invln2@[???]
                       Unresolved local var: f64 P1@[???]
                       Unresolved local var: f64 P2@[???]
                       Unresolved local var: f64 P3@[???]
                       Unresolved local var: f64 P4@[???]
                       Unresolved local var: f64 P5@[???]
                       Unresolved local var: u64 ux@[???]
                       Unresolved local var: u64 hx@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f64 hi@[???]
                       Unresolved local var: f64 lo@[???]
                       Unresolved local var: f64 xx@[???]
                       Unresolved local var: f64 c@[???]
                       Unresolved local var: f64 y@[???] */
  uVar1 = (uint)((ulonglong)x_ >> 0x20);
  if (NAN((double)x_)) {
    return x_;
  }
  uVar3 = uVar1 & 0x7fffffff;
  iVar2 = (int)uVar1 >> 0x1f;
  if (uVar3 < 0x4086232b) {
    if (uVar3 < 0x3fd62e43) {
      if (uVar3 < 0x3e300001) {
        return (f64)((double)x_ + 1.0);
      }
      dVar5 = 0.0;
      iVar2 = 0;
      dVar6 = (double)x_;
      goto LAB_00045a34;
    }
                    /* Unresolved local var: f64 dk@[???] */
    if (0x3ff0a2b2 < uVar3) goto LAB_000459f8;
    iVar2 = (-iVar2 ^ 1U) + iVar2;
  }
  else {
    if (0x7ff00000 < uVar3) {
      return x_;
    }
    if (709.782712893384 < (double)x_) {
      return (f64)((double)x_ * 8.98846567431158e+307);
    }
    if (((double)x_ < -708.3964185322641) && ((double)x_ < -745.1332191019411)) {
      return 0.0;
    }
LAB_000459f8:
    iVar2 = (int)(longlong)
                 (*(double *)(__anon_1006646779 + iVar2 * -8) + (double)x_ * 1.4426950408889634);
  }
  dVar5 = (double)VectorSignedToFloat(iVar2,(byte)((in_fpscr & 0xfffffff) >> 0x16) & 3);
  x_ = (f64)((double)x_ + dVar5 * -0.6931471803691238);
  dVar5 = dVar5 * 1.9082149292705877e-10;
  dVar6 = (double)x_ - dVar5;
LAB_00045a34:
  dVar7 = dVar6 * dVar6;
  dVar7 = dVar6 - dVar7 * (dVar7 * (dVar7 * (dVar7 * (dVar7 * 4.1381367970572385e-08 +
                                                     -1.6533902205465252e-06) +
                                            6.613756321437934e-05) + -0.0027777777777015593) +
                          0.16666666666666602);
  dVar6 = (double)x_ + ((dVar6 * dVar7) / (2.0 - dVar7) - dVar5) + 1.0;
  if (iVar2 == 0) {
    return (f64)dVar6;
  }
  fVar4 = ldexp__func_38((f64)dVar6,iVar2);
  return fVar4;
}

