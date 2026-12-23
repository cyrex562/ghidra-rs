
double cos_f64(double param_1)

{
  uint uVar1;
  ulonglong uVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double local_20;
  double dStack_18;
  
  uVar2 = (ulonglong)param_1 >> 0x20 & 0x7fffffff;
  if (uVar2 < 0x3fe921fc) {
    if (uVar2 < 0x3e46a09e) {
      dVar3 = 1.0;
    }
    else {
      dVar4 = param_1 * param_1;
      dVar3 = 1.0 - dVar4 * 0.5;
      dVar3 = dVar3 + ((1.0 - dVar3) - dVar4 * 0.5) +
                      dVar4 * (dVar4 * (dVar4 * (dVar4 * 2.480158728947673e-05 +
                                                -0.001388888888887411) + 0.0416666666666666) +
                              dVar4 * dVar4 * dVar4 * dVar4 *
                              (dVar4 * (dVar4 * -1.1359647557788195e-11 + 2.087572321298175e-09) +
                              -2.7557314351390663e-07)) + param_1 * -0.0;
    }
  }
  else if (uVar2 >> 0x14 < 0x7ff) {
    uVar1 = rem_pio2(param_1,(double (*) [2])&local_20);
    uVar1 = uVar1 & 3;
    dVar4 = local_20 * local_20;
    dVar5 = dVar4 * dVar4;
    if (uVar1 < 2) {
      if (uVar1 == 0) {
        dVar3 = 1.0 - dVar4 * 0.5;
        dVar3 = dVar3 + ((1.0 - dVar3) - dVar4 * 0.5) +
                        (dVar4 * (dVar4 * ((dVar4 * 2.480158728947673e-05 + -0.001388888888887411) *
                                           dVar4 + 0.0416666666666666) +
                                 dVar5 * dVar5 *
                                 ((2.087572321298175e-09 - dVar4 * 1.1359647557788195e-11) * dVar4 +
                                 -2.7557314351390663e-07)) - local_20 * dStack_18);
      }
      else {
        dVar3 = -(local_20 -
                 (local_20 * dVar4 * 0.16666666666666632 +
                 (dVar4 * (dStack_18 * 0.5 -
                          local_20 * dVar4 *
                          (dVar4 * dVar5 * (dVar4 * 1.58969099521155e-10 + -2.5050760253406863e-08)
                          + dVar4 * (dVar4 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                            0.00833333333332249)) - dStack_18)));
      }
    }
    else if (uVar1 == 2) {
      dVar3 = 1.0 - dVar4 * 0.5;
      dVar3 = -(dVar3 + ((1.0 - dVar3) - dVar4 * 0.5) +
                        (dVar4 * (dVar4 * ((dVar4 * 2.480158728947673e-05 + -0.001388888888887411) *
                                           dVar4 + 0.0416666666666666) +
                                 dVar5 * dVar5 *
                                 ((2.087572321298175e-09 - dVar4 * 1.1359647557788195e-11) * dVar4 +
                                 -2.7557314351390663e-07)) - local_20 * dStack_18));
    }
    else {
      dVar3 = local_20 -
              (local_20 * dVar4 * 0.16666666666666632 +
              (dVar4 * (dStack_18 * 0.5 -
                       local_20 * dVar4 *
                       (dVar4 * dVar5 * (dVar4 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                       dVar4 * (dVar4 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                       0.00833333333332249)) - dStack_18));
    }
  }
  else {
    dVar3 = param_1 - param_1;
  }
  return dVar3;
}

