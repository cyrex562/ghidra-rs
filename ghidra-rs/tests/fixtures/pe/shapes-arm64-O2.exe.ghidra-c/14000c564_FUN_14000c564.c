
void FUN_14000c564(double param_1,double *param_2)

{
  uint uVar1;
  double dVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double local_30;
  double dStack_28;
  
  uVar1 = (uint)((ulonglong)param_1 >> 0x20) & 0x7fffffff;
  if (uVar1 < 0x3fe921fc) {
    if (uVar1 < 0x3e46a09e) {
      *param_2 = param_1;
      param_2[1] = 1.0;
      return;
    }
    dVar2 = param_1 * param_1;
    dVar4 = dVar2 * dVar2;
    dVar3 = 1.0 - dVar2 * 0.5;
    *param_2 = param_1 + param_1 * dVar2 *
                         (dVar2 * (dVar2 * dVar4 *
                                   (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                                  dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795)
                                  + 0.00833333333332249) + -0.16666666666666632);
    param_2[1] = dVar3 + ((1.0 - dVar3) - dVar2 * 0.5) +
                         dVar2 * (dVar2 * (dVar2 * (dVar2 * 2.480158728947673e-05 +
                                                   -0.001388888888887411) + 0.0416666666666666) +
                                 dVar4 * dVar4 *
                                 (dVar2 * (dVar2 * -1.1359647557788195e-11 + 2.087572321298175e-09)
                                 + -2.7557314351390663e-07)) + param_1 * -0.0;
    return;
  }
  if (0x7fe < uVar1 >> 0x14) {
    *param_2 = param_1 - param_1;
    param_2[1] = param_1 - param_1;
    return;
  }
  uVar1 = FUN_140007c64(param_1,&local_30);
  dVar4 = local_30 * local_30;
  dVar5 = dVar4 * dVar4;
  dVar2 = 1.0 - dVar4 * 0.5;
  uVar1 = uVar1 & 3;
  dVar3 = local_30 -
          (local_30 * dVar4 * 0.16666666666666632 +
          (dVar4 * (dStack_28 * 0.5 -
                   local_30 * dVar4 *
                   (dVar4 * dVar5 * (dVar4 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                   dVar4 * (dVar4 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                   0.00833333333332249)) - dStack_28));
  dVar2 = dVar2 + ((1.0 - dVar2) - dVar4 * 0.5) +
                  (dVar4 * (dVar4 * (dVar4 * (dVar4 * 2.480158728947673e-05 + -0.001388888888887411)
                                    + 0.0416666666666666) +
                           dVar5 * dVar5 *
                           (dVar4 * (dVar4 * -1.1359647557788195e-11 + 2.087572321298175e-09) +
                           -2.7557314351390663e-07)) - local_30 * dStack_28);
  if (uVar1 < 2) {
    if (uVar1 == 0) {
LAB_14000c848:
      *param_2 = dVar3;
      param_2[1] = dVar2;
      return;
    }
    dVar3 = -dVar3;
  }
  else {
    if (uVar1 == 2) {
      dVar3 = -dVar3;
      dVar2 = -dVar2;
      goto LAB_14000c848;
    }
    dVar2 = -dVar2;
  }
  *param_2 = dVar2;
  param_2[1] = dVar3;
  return;
}

