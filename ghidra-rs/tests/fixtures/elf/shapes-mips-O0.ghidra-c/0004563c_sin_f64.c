
f64 sin_f64(f64 x)

{
  uint uVar1;
  f64 (*in_a2) [2];
  f64 in_f0_1;
  double dVar2;
  double dVar3;
  double dVar4;
  double local_20;
  double local_18;
  
                    /* Unresolved local var: f64[2] y@[DW_OP_breg29(sp): +16]
                       Unresolved local var: u64 ix@[???]
                       Unresolved local var: i32 n@[???] */
  uVar1 = (uint)((ulonglong)in_f0_1 >> 0x20) & 0x7fffffff;
  if (uVar1 < 0x3fe921fc) {
    if (0x3e4 < uVar1 >> 0x14) {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
      dVar2 = (double)in_f0_1 * (double)in_f0_1;
      in_f0_1 = (f64)((double)in_f0_1 * dVar2 *
                      (dVar2 * (dVar2 * dVar2 * dVar2 *
                                (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                               dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                               0.00833333333332249) + -0.16666666666666632) + (double)in_f0_1);
    }
  }
  else if (uVar1 >> 0x14 < 0x7ff) {
    uVar1 = rem_pio2(x,in_a2);
    dVar2 = local_20 * local_20;
    dVar3 = dVar2 * dVar2;
    switch(uVar1 & 3) {
    case 0:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
      in_f0_1 = (f64)(local_20 -
                     (local_20 * dVar2 * 0.16666666666666632 +
                     (dVar2 * (local_18 * 0.5 -
                              local_20 * dVar2 *
                              (dVar2 * dVar3 *
                               (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                              dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                              0.00833333333332249)) - local_18)));
      break;
    case 1:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
      dVar4 = 1.0 - dVar2 * 0.5;
      in_f0_1 = (f64)(dVar4 + ((1.0 - dVar4) - dVar2 * 0.5) +
                              (dVar2 * (dVar2 * (dVar2 * (dVar2 * 2.480158728947673e-05 +
                                                         -0.001388888888887411) + 0.0416666666666666
                                                ) +
                                       dVar3 * dVar3 *
                                       (dVar2 * (dVar2 * -1.1359647557788195e-11 +
                                                2.087572321298175e-09) + -2.7557314351390663e-07)) -
                              local_20 * local_18));
      break;
    case 2:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
      in_f0_1 = (f64)-(local_20 -
                      (local_20 * dVar2 * 0.16666666666666632 +
                      (dVar2 * (local_18 * 0.5 -
                               local_20 * dVar2 *
                               (dVar2 * dVar3 *
                                (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                               dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                               0.00833333333332249)) - local_18)));
      break;
    case 3:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
      dVar4 = 1.0 - dVar2 * 0.5;
      in_f0_1 = (f64)-(dVar4 + ((1.0 - dVar4) - dVar2 * 0.5) +
                               (dVar2 * (dVar2 * (dVar2 * (dVar2 * 2.480158728947673e-05 +
                                                          -0.001388888888887411) +
                                                 0.0416666666666666) +
                                        dVar3 * dVar3 *
                                        (dVar2 * (dVar2 * -1.1359647557788195e-11 +
                                                 2.087572321298175e-09) + -2.7557314351390663e-07))
                               - local_20 * local_18));
    }
  }
  else {
    in_f0_1 = (f64)((double)in_f0_1 - (double)in_f0_1);
  }
  return in_f0_1;
}

