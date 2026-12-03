
/* WARNING: Unknown calling convention */

f64 sin_f64(f64 x)

{
  uint uVar1;
  double dVar2;
  double dVar3;
  double dVar4;
  double local_18;
  double local_10;
  
                    /* Unresolved local var: f64[2] y@[DW_OP_breg13(sp): +16]
                       Unresolved local var: u64 ix@[???]
                       Unresolved local var: i32 n@[???] */
  uVar1 = (uint)((ulonglong)x >> 0x20) & 0x7fffffff;
  if (0x3fe921fb < uVar1) {
    if (0x7fefffff < uVar1) {
      return (f64)((double)x - (double)x);
    }
    uVar1 = rem_pio2(x,(f64 (*) [2])&local_18);
    dVar2 = local_18 * local_18;
    dVar3 = dVar2 * dVar2;
    switch(uVar1 & 3) {
    case 0:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
      return (f64)(local_18 -
                  ((dVar2 * (local_10 * 0.5 -
                            local_18 * dVar2 *
                            (dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                             0.00833333333332249 +
                            dVar2 * dVar3 * (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08)
                            )) - local_10) + local_18 * dVar2 * 0.16666666666666632));
    case 1:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
      dVar4 = 1.0 - dVar2 * 0.5;
      return (f64)(dVar4 + ((1.0 - dVar4) - dVar2 * 0.5) +
                           (dVar2 * (dVar3 * dVar3 *
                                     (dVar2 * (dVar2 * -1.1359647557788195e-11 +
                                              2.087572321298175e-09) + -2.7557314351390663e-07) +
                                    dVar2 * (dVar2 * (dVar2 * 2.480158728947673e-05 +
                                                     -0.001388888888887411) + 0.0416666666666666)) -
                           local_18 * local_10));
    case 2:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
      return (f64)-(local_18 -
                   ((dVar2 * (local_10 * 0.5 -
                             local_18 * dVar2 *
                             (dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                              0.00833333333332249 +
                             dVar2 * dVar3 *
                             (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08))) - local_10)
                   + local_18 * dVar2 * 0.16666666666666632));
    case 3:
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
      dVar4 = 1.0 - dVar2 * 0.5;
      return (f64)-(dVar4 + ((1.0 - dVar4) - dVar2 * 0.5) +
                            (dVar2 * (dVar3 * dVar3 *
                                      (dVar2 * (dVar2 * -1.1359647557788195e-11 +
                                               2.087572321298175e-09) + -2.7557314351390663e-07) +
                                     dVar2 * (dVar2 * (dVar2 * 2.480158728947673e-05 +
                                                      -0.001388888888887411) + 0.0416666666666666))
                            - local_18 * local_10));
    }
  }
  if (0x3e4fffff < uVar1) {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
    dVar2 = (double)x * (double)x;
    return (f64)((double)x +
                (double)x * dVar2 *
                (dVar2 * (dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                          0.00833333333332249 +
                         dVar2 * dVar2 * dVar2 *
                         (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08)) +
                -0.16666666666666632));
  }
  if (uVar1 < 0x100000) {
    return x;
  }
  return x;
}

