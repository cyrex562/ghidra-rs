
undefined1 sincos_f64(struct___f64__f64__ *param_1,double param_2)

{
  struct___f64__f64__ *psVar1;
  uint uVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double local_30;
  double dStack_28;
  
  uVar2 = (uint)((ulonglong)param_2 >> 0x20) & 0x7fffffff;
  psVar1 = param_1;
  if (uVar2 < 0x3fe921fc) {
    if (uVar2 < 0x3e46a09e) {
      param_1->_ = param_2;
      param_1->_ = 1.0;
    }
    else {
      dVar3 = param_2 * param_2;
      dVar5 = dVar3 * dVar3;
      dVar4 = 1.0 - dVar3 * 0.5;
      param_1->_ = param_2 + param_2 * dVar3 *
                             (dVar3 * (dVar3 * dVar5 *
                                       (dVar3 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                                      dVar3 * (dVar3 * 2.7557313707070068e-06 +
                                              -0.0001984126982985795) + 0.00833333333332249) +
                             -0.16666666666666632);
      param_1->_ = dVar4 + ((1.0 - dVar4) - dVar3 * 0.5) +
                           dVar3 * (dVar3 * (dVar3 * (dVar3 * 2.480158728947673e-05 +
                                                     -0.001388888888887411) + 0.0416666666666666) +
                                   dVar5 * dVar5 *
                                   (dVar3 * (dVar3 * -1.1359647557788195e-11 + 2.087572321298175e-09
                                            ) + -2.7557314351390663e-07)) + param_2 * -0.0;
    }
    goto LAB_14000c858;
  }
  if (0x7fe < uVar2 >> 0x14) {
    param_1->_ = param_2 - param_2;
    param_1->_ = param_2 - param_2;
    goto LAB_14000c858;
  }
  uVar2 = rem_pio2(param_2,(double (*) [2])&local_30);
  psVar1 = (struct___f64__f64__ *)(ulonglong)uVar2;
  dVar5 = local_30 * local_30;
  dVar6 = dVar5 * dVar5;
  dVar3 = 1.0 - dVar5 * 0.5;
  uVar2 = uVar2 & 3;
  dVar4 = local_30 -
          (local_30 * dVar5 * 0.16666666666666632 +
          (dVar5 * (dStack_28 * 0.5 -
                   local_30 * dVar5 *
                   (dVar5 * dVar6 * (dVar5 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                   dVar5 * (dVar5 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                   0.00833333333332249)) - dStack_28));
  dVar3 = dVar3 + ((1.0 - dVar3) - dVar5 * 0.5) +
                  (dVar5 * (dVar5 * (dVar5 * (dVar5 * 2.480158728947673e-05 + -0.001388888888887411)
                                    + 0.0416666666666666) +
                           dVar6 * dVar6 *
                           (dVar5 * (dVar5 * -1.1359647557788195e-11 + 2.087572321298175e-09) +
                           -2.7557314351390663e-07)) - local_30 * dStack_28);
  if (uVar2 < 2) {
    if (uVar2 == 0) {
LAB_14000c848:
      param_1->_ = dVar4;
      param_1->_ = dVar3;
      goto LAB_14000c858;
    }
    dVar4 = -dVar4;
  }
  else {
    if (uVar2 == 2) {
      dVar4 = -dVar4;
      dVar3 = -dVar3;
      goto LAB_14000c848;
    }
    dVar3 = -dVar3;
  }
  param_1->_ = dVar3;
  param_1->_ = dVar4;
LAB_14000c858:
  return (char)psVar1;
}

