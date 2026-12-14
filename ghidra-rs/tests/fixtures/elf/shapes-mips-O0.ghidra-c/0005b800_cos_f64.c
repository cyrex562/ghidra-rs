
f64 cos_f64(f64 x)

{
  uint uVar1;
  f64 (*in_a2) [2];
  double in_f0_1;
  f64 fVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double local_20;
  double local_18;
  
                    /* Unresolved local var: f64[2] y@[DW_OP_breg29(sp): +8]
                       Unresolved local var: u64 ix@[???]
                       Unresolved local var: i32 n@[???] */
  uVar1 = (uint)((ulonglong)in_f0_1 >> 0x20) & 0x7fffffff;
  if (uVar1 < 0x3fe921fc) {
    if (uVar1 < 0x3e46a09e) {
      fVar2 = 1.0;
    }
    else {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
      dVar3 = in_f0_1 * in_f0_1;
      dVar4 = 1.0 - dVar3 * 0.5;
      fVar2 = (f64)(dVar4 + ((1.0 - dVar4) - dVar3 * 0.5) +
                            dVar3 * (dVar3 * (dVar3 * (dVar3 * 2.480158728947673e-05 +
                                                      -0.001388888888887411) + 0.0416666666666666) +
                                    dVar3 * dVar3 * dVar3 * dVar3 *
                                    (dVar3 * (dVar3 * -1.1359647557788195e-11 +
                                             2.087572321298175e-09) + -2.7557314351390663e-07)) +
                            in_f0_1 * -0.0);
    }
  }
  else if (uVar1 >> 0x14 < 0x7ff) {
    uVar1 = rem_pio2(x,in_a2);
    dVar3 = local_20 * local_20;
    dVar4 = dVar3 * dVar3;
    switch(uVar1 & 3) {
    case 0:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
      dVar5 = 1.0 - dVar3 * 0.5;
      fVar2 = (f64)(dVar5 + ((1.0 - dVar5) - dVar3 * 0.5) +
                            (dVar3 * (dVar3 * (dVar3 * (dVar3 * 2.480158728947673e-05 +
                                                       -0.001388888888887411) + 0.0416666666666666)
                                     + dVar4 * dVar4 *
                                       (dVar3 * (dVar3 * -1.1359647557788195e-11 +
                                                2.087572321298175e-09) + -2.7557314351390663e-07)) -
                            local_20 * local_18));
      break;
    case 1:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
      fVar2 = (f64)-(local_20 -
                    (local_20 * dVar3 * 0.16666666666666632 +
                    (dVar3 * (local_18 * 0.5 -
                             local_20 * dVar3 *
                             (dVar3 * dVar4 *
                              (dVar3 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                             dVar3 * (dVar3 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                             0.00833333333332249)) - local_18)));
      break;
    case 2:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
      dVar5 = 1.0 - dVar3 * 0.5;
      fVar2 = (f64)-(dVar5 + ((1.0 - dVar5) - dVar3 * 0.5) +
                             (dVar3 * (dVar3 * (dVar3 * (dVar3 * 2.480158728947673e-05 +
                                                        -0.001388888888887411) + 0.0416666666666666)
                                      + dVar4 * dVar4 *
                                        (dVar3 * (dVar3 * -1.1359647557788195e-11 +
                                                 2.087572321298175e-09) + -2.7557314351390663e-07))
                             - local_20 * local_18));
      break;
    case 3:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
      fVar2 = (f64)(local_20 -
                   (local_20 * dVar3 * 0.16666666666666632 +
                   (dVar3 * (local_18 * 0.5 -
                            local_20 * dVar3 *
                            (dVar3 * dVar4 *
                             (dVar3 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                            dVar3 * (dVar3 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                            0.00833333333332249)) - local_18)));
    }
  }
  else {
    fVar2 = (f64)(in_f0_1 - in_f0_1);
  }
  return fVar2;
}

