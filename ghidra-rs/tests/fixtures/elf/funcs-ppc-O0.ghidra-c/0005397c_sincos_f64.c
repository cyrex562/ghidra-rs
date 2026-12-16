
/* WARNING: Unknown calling convention */

void sincos_f64(f64 x)

{
  double *in__r3;
  uint uVar1;
  double dVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  f64 in_stack_ffffffc8;
  uint local_20;
  double local_18;
  double local_10;
  
                    /* Unresolved local var: f64[2] y@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 c@[???] */
  local_20 = (uint)((ulonglong)x >> 0x20);
  if ((local_20 & 0x7fffffff) < 0x3fe921fc) {
    if ((local_20 & 0x7fffffff) < 0x3e46a09e) {
      *(undefined4 *)((int)in__r3 + 0xc) = 0;
      *in__r3 = (double)x;
      *(undefined4 *)(in__r3 + 1) = 0x3ff00000;
    }
    else {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
      dVar2 = (double)x * (double)x;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
      dVar4 = dVar2 * dVar2;
      dVar3 = 1.0 - dVar2 * 0.5;
      *in__r3 = (double)x +
                (double)x * dVar2 *
                (dVar2 * (dVar2 * dVar4 * (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                         dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                         0.00833333333332249) + -0.16666666666666632);
      in__r3[1] = dVar3 + ((1.0 - dVar3) - dVar2 * 0.5) +
                          dVar2 * (dVar2 * (dVar2 * (dVar2 * 2.480158728947673e-05 +
                                                    -0.001388888888887411) + 0.0416666666666666) +
                                  dVar4 * dVar4 *
                                  (dVar2 * (dVar2 * -1.1359647557788195e-11 + 2.087572321298175e-09)
                                  + -2.7557314351390663e-07)) + (double)x * -0.0;
    }
  }
  else if ((local_20 >> 0x14 & 0x7ff) < 0x7ff) {
    uVar1 = rem_pio2(in_stack_ffffffc8,(f64 (*) [2])&local_18);
    uVar1 = uVar1 & 3;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 v@[???]
                       Unresolved local var: f64 r@[???] */
    dVar4 = local_18 * local_18;
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 w@[???] */
    dVar5 = dVar4 * dVar4;
    dVar3 = 1.0 - dVar4 * 0.5;
    dVar2 = local_18 -
            (local_18 * dVar4 * 0.16666666666666632 +
            (dVar4 * (local_10 * 0.5 -
                     local_18 * dVar4 *
                     (dVar4 * dVar5 * (dVar4 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                     dVar4 * (dVar4 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                     0.00833333333332249)) - local_10));
    dVar3 = dVar3 + ((1.0 - dVar3) - dVar4 * 0.5) +
                    (dVar4 * (dVar4 * (dVar4 * (dVar4 * 2.480158728947673e-05 +
                                               -0.001388888888887411) + 0.0416666666666666) +
                             dVar5 * dVar5 *
                             (dVar4 * (dVar4 * -1.1359647557788195e-11 + 2.087572321298175e-09) +
                             -2.7557314351390663e-07)) - local_18 * local_10);
    if (uVar1 < 2) {
      if (uVar1 == 0) {
        *in__r3 = dVar2;
        in__r3[1] = dVar3;
        return;
      }
      *in__r3 = dVar3;
      dVar2 = -dVar2;
    }
    else if (uVar1 == 2) {
      *in__r3 = -dVar2;
      dVar2 = -dVar3;
    }
    else {
      *in__r3 = -dVar3;
    }
    in__r3[1] = dVar2;
  }
  else {
                    /* Unresolved local var: f64 result@[???] */
    *in__r3 = (double)x - (double)x;
    in__r3[1] = (double)x - (double)x;
  }
  return;
}

