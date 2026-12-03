
/* WARNING: Unknown calling convention */

void sincos_f64(f64 x)

{
  f64 *in_r0;
  uint uVar1;
  double dVar2;
  f64 fVar3;
  f64 fVar4;
  double dVar5;
  double dVar6;
  double local_20;
  double local_18;
  
                    /* Unresolved local var: f64[2] y@[DW_OP_breg13(sp): +16]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: f64 c@[???]
                       Unresolved local var: f64 s@[???] */
  uVar1 = (uint)((ulonglong)x >> 0x20) & 0x7fffffff;
  if (0x3fe921fb < uVar1) {
    if (0x7fefffff < uVar1) {
                    /* Unresolved local var: f64 result@[???] */
      *in_r0 = (f64)((double)x - (double)x);
      in_r0[1] = (f64)((double)x - (double)x);
      return;
    }
    uVar1 = rem_pio2(x,(f64 (*) [2])&local_20);
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
    dVar2 = local_20 * local_20;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
    dVar6 = dVar2 * dVar2;
    dVar5 = 1.0 - dVar2 * 0.5;
    fVar4 = (f64)(dVar5 + ((1.0 - dVar5) - dVar2 * 0.5) +
                          (dVar2 * (dVar6 * dVar6 *
                                    (dVar2 * (dVar2 * -1.1359647557788195e-11 +
                                             2.087572321298175e-09) + -2.7557314351390663e-07) +
                                   dVar2 * (dVar2 * (dVar2 * 2.480158728947673e-05 +
                                                    -0.001388888888887411) + 0.0416666666666666)) -
                          local_20 * local_18));
    fVar3 = (f64)(local_20 -
                 ((dVar2 * (local_18 * 0.5 -
                           local_20 * dVar2 *
                           (dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                            0.00833333333332249 +
                           dVar2 * dVar6 * (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08))
                           ) - local_18) + local_20 * dVar2 * 0.16666666666666632));
    switch(uVar1 & 3) {
    case 1:
      *in_r0 = fVar4;
      in_r0[1] = (f64)-(double)fVar3;
      return;
    case 2:
      fVar4 = (f64)-(double)fVar4;
      fVar3 = (f64)-(double)fVar3;
      break;
    case 3:
      *in_r0 = (f64)-(double)fVar4;
      in_r0[1] = fVar3;
      return;
    }
    *in_r0 = fVar3;
    in_r0[1] = fVar4;
    return;
  }
  if (uVar1 < 0x3e46a09e) {
    *in_r0 = x;
    in_r0[1] = 1.0;
    return;
  }
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
  dVar2 = (double)x * (double)x;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 w@[???] */
  dVar5 = dVar2 * dVar2;
  dVar6 = 1.0 - dVar2 * 0.5;
  *in_r0 = (f64)((double)x +
                (double)x * dVar2 *
                (dVar2 * (dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                          0.00833333333332249 +
                         dVar2 * dVar5 * (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08)) +
                -0.16666666666666632));
  in_r0[1] = (f64)(dVar6 + ((1.0 - dVar6) - dVar2 * 0.5) +
                           (double)x * -0.0 +
                           dVar2 * (dVar5 * dVar5 *
                                    (dVar2 * (dVar2 * -1.1359647557788195e-11 +
                                             2.087572321298175e-09) + -2.7557314351390663e-07) +
                                   dVar2 * (dVar2 * (dVar2 * 2.480158728947673e-05 +
                                                    -0.001388888888887411) + 0.0416666666666666)));
  return;
}

