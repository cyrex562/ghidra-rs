
f64 exp_f64(f64 x_)

{
  uint uVar1;
  i32 in_a2;
  double in_f0_1;
  uint uVar3;
  f64 fVar2;
  int iVar4;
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
  if (NAN(in_f0_1)) {
    return (f64)in_f0_1;
  }
  uVar3 = (uint)((ulonglong)in_f0_1 >> 0x20);
  uVar1 = uVar3 & 0x7fffffff;
  iVar4 = (int)uVar3 >> 0x1f;
  if (uVar1 < 0x4086232b) {
    if (uVar1 < 0x3fd62e43) {
      if (uVar1 < 0x3e300001) {
        return (f64)(in_f0_1 + 1.0);
      }
      iVar4 = 0;
      dVar5 = 0.0;
      dVar6 = in_f0_1;
      goto LAB_00059e5c;
    }
                    /* Unresolved local var: f64 dk@[???] */
    if (0x3ff0a2b2 < uVar1) goto LAB_00059e14;
    iVar4 = (-iVar4 ^ 1U) + iVar4;
  }
  else {
    if (0x7ff00000 < uVar1) {
      return (f64)in_f0_1;
    }
    if (709.782712893384 < in_f0_1) {
      return (f64)(in_f0_1 * 8.98846567431158e+307);
    }
    if ((in_f0_1 < -708.3964185322641) && (in_f0_1 < -745.1332191019411)) {
      return 0.0;
    }
LAB_00059e14:
    iVar4 = (int)(in_f0_1 * 1.4426950408889634 + *(double *)(__anon_973092824 + iVar4 * -8));
  }
  in_f0_1 = (double)iVar4 * -0.6931471803691238 + in_f0_1;
  dVar5 = (double)iVar4 * 1.9082149292705877e-10;
  dVar6 = in_f0_1 - dVar5;
LAB_00059e5c:
  dVar7 = dVar6 * dVar6;
  dVar7 = dVar6 - dVar7 * (dVar7 * (dVar7 * (dVar7 * (dVar7 * 4.1381367970572385e-08 +
                                                     -1.6533902205465252e-06) +
                                            6.613756321437934e-05) + -0.0027777777777015593) +
                          0.16666666666666602);
  fVar2 = (f64)(in_f0_1 + ((dVar6 * dVar7) / (2.0 - dVar7) - dVar5) + 1.0);
  if (iVar4 != 0) {
    fVar2 = ldexp__func_29(x_,in_a2);
  }
  return fVar2;
}

