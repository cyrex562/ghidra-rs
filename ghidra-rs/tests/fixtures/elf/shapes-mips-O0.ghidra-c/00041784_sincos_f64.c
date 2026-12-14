
void sincos_f64(f64 x)

{
  uint uVar1;
  double *in_a0;
  f64 (*in_a2) [2];
  double in_f0_1;
  double dVar2;
  double dVar3;
  double dVar4;
  double local_30;
  double local_28;
  
                    /* Unresolved local var: f64[2] y@[DW_OP_breg29(sp): +16]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: f64 c@[???]
                       Unresolved local var: f64 s@[???] */
  uVar1 = (uint)((ulonglong)in_f0_1 >> 0x20) & 0x7fffffff;
  if (uVar1 < 0x3fe921fc) {
    if (uVar1 < 0x3e46a09e) {
      *(undefined4 *)((int)in_a0 + 0xc) = 0x3ff00000;
      *in_a0 = in_f0_1;
      *(undefined4 *)(in_a0 + 1) = 0;
    }
    else {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
      dVar2 = in_f0_1 * in_f0_1;
      dVar3 = dVar2 * dVar2;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
      *in_a0 = in_f0_1 * dVar2 *
               (dVar2 * (dVar2 * dVar3 * (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                        dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                        0.00833333333332249) + -0.16666666666666632) + in_f0_1;
      dVar4 = 1.0 - dVar2 * 0.5;
      in_a0[1] = dVar4 + ((1.0 - dVar4) - dVar2 * 0.5) +
                         dVar2 * (dVar2 * (dVar2 * (dVar2 * 2.480158728947673e-05 +
                                                   -0.001388888888887411) + 0.0416666666666666) +
                                 dVar3 * dVar3 *
                                 (dVar2 * (dVar2 * -1.1359647557788195e-11 + 2.087572321298175e-09)
                                 + -2.7557314351390663e-07)) + in_f0_1 * -0.0;
    }
  }
  else if (uVar1 >> 0x14 < 0x7ff) {
    uVar1 = rem_pio2(x,in_a2);
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
    dVar2 = local_30 * local_30;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
    dVar4 = dVar2 * dVar2;
    dVar3 = 1.0 - dVar2 * 0.5;
    dVar3 = dVar3 + ((1.0 - dVar3) - dVar2 * 0.5) +
                    (dVar2 * (dVar2 * (dVar2 * (dVar2 * 2.480158728947673e-05 +
                                               -0.001388888888887411) + 0.0416666666666666) +
                             dVar4 * dVar4 *
                             (dVar2 * (dVar2 * -1.1359647557788195e-11 + 2.087572321298175e-09) +
                             -2.7557314351390663e-07)) - local_30 * local_28);
    dVar2 = local_30 -
            (local_30 * dVar2 * 0.16666666666666632 +
            (dVar2 * (local_28 * 0.5 -
                     local_30 * dVar2 *
                     (dVar2 * dVar4 * (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                     dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                     0.00833333333332249)) - local_28));
    switch(uVar1 & 3) {
    case 0:
      in_a0[1] = dVar3;
      *in_a0 = dVar2;
      break;
    case 1:
      *in_a0 = dVar3;
      in_a0[1] = -dVar2;
      break;
    case 2:
      in_a0[1] = -dVar3;
      *in_a0 = -dVar2;
      break;
    case 3:
      in_a0[1] = dVar2;
      *in_a0 = -dVar3;
    }
  }
  else {
                    /* Unresolved local var: f64 result@[???] */
    in_a0[1] = in_f0_1 - in_f0_1;
    *in_a0 = in_f0_1 - in_f0_1;
  }
  return;
}

