
void FUN_0040bc60(double *param_1)

{
  uint uVar1;
  double in_d0;
  double dVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double local_20;
  double local_18;
  
  uVar1 = (uint)((ulonglong)in_d0 >> 0x20) & 0x7fffffff;
  if (uVar1 < 0x3fe921fc) {
    if (uVar1 < 0x3e46a09e) {
      dVar3 = 1.0;
    }
    else {
      dVar2 = in_d0 * in_d0;
      dVar5 = dVar2 * dVar2;
      dVar4 = in_d0 * -0.0;
      dVar3 = 1.0 - dVar2 * 0.5;
      in_d0 = in_d0 + in_d0 * dVar2 *
                      (dVar2 * (dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                                0.00833333333332249 +
                               dVar2 * dVar5 *
                               (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08)) +
                      -0.16666666666666632);
      dVar3 = dVar3 + ((1.0 - dVar3) - dVar2 * 0.5) +
                      dVar4 + dVar2 * (dVar5 * dVar5 *
                                       (dVar2 * (dVar2 * -1.1359647557788195e-11 +
                                                2.087572321298175e-09) + -2.7557314351390663e-07) +
                                      dVar2 * (dVar2 * (dVar2 * 2.480158728947673e-05 +
                                                       -0.001388888888887411) + 0.0416666666666666))
      ;
    }
    *param_1 = in_d0;
  }
  else {
    if (uVar1 < 0x7ff00000) {
      uVar1 = FUN_00405cf0(&local_20);
      dVar2 = local_20 * local_20;
      dVar4 = dVar2 * dVar2;
      dVar3 = 1.0 - dVar2 * 0.5;
      dVar3 = dVar3 + ((1.0 - dVar3) - dVar2 * 0.5) +
                      (dVar2 * (dVar4 * dVar4 *
                                (dVar2 * (dVar2 * -1.1359647557788195e-11 + 2.087572321298175e-09) +
                                -2.7557314351390663e-07) +
                               dVar2 * (dVar2 * (dVar2 * 2.480158728947673e-05 +
                                                -0.001388888888887411) + 0.0416666666666666)) -
                      local_20 * local_18);
      local_20 = local_20 -
                 ((dVar2 * (local_18 * 0.5 -
                           local_20 * dVar2 *
                           (dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                            0.00833333333332249 +
                           dVar2 * dVar4 * (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08))
                           ) - local_18) + local_20 * dVar2 * 0.16666666666666632);
      switch(uVar1 & 3) {
      case 1:
        local_20 = -local_20;
        break;
      case 2:
        dVar3 = -dVar3;
        local_20 = -local_20;
      case 0:
        *param_1 = local_20;
        param_1[1] = dVar3;
        return;
      case 3:
        dVar3 = -dVar3;
      }
      *param_1 = dVar3;
      param_1[1] = local_20;
      return;
    }
    dVar3 = in_d0 - in_d0;
    *param_1 = dVar3;
  }
  param_1[1] = dVar3;
  return;
}

