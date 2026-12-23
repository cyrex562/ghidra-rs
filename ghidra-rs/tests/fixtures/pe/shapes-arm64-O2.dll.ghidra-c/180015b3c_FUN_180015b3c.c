
undefined1  [16] FUN_180015b3c(double param_1)

{
  undefined1 auVar1 [16];
  uint uVar2;
  ulonglong uVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double local_20;
  double dStack_18;
  
  uVar3 = (ulonglong)param_1 >> 0x20 & 0x7fffffff;
  if (uVar3 < 0x3fe921fc) {
    if (uVar3 < 0x3e46a09e) {
      dVar4 = 1.0;
    }
    else {
      dVar5 = param_1 * param_1;
      dVar4 = 1.0 - dVar5 * 0.5;
      dVar4 = dVar4 + ((1.0 - dVar4) - dVar5 * 0.5) +
                      dVar5 * (dVar5 * (dVar5 * (dVar5 * 2.480158728947673e-05 +
                                                -0.001388888888887411) + 0.0416666666666666) +
                              dVar5 * dVar5 * dVar5 * dVar5 *
                              (dVar5 * (dVar5 * -1.1359647557788195e-11 + 2.087572321298175e-09) +
                              -2.7557314351390663e-07)) + param_1 * -0.0;
    }
  }
  else if (uVar3 >> 0x14 < 0x7ff) {
    uVar2 = FUN_180007a54(param_1,&local_20);
    uVar2 = uVar2 & 3;
    dVar5 = local_20 * local_20;
    dVar6 = dVar5 * dVar5;
    if (uVar2 < 2) {
      if (uVar2 == 0) {
        dVar4 = 1.0 - dVar5 * 0.5;
        dVar4 = dVar4 + ((1.0 - dVar4) - dVar5 * 0.5) +
                        (dVar5 * (dVar5 * ((dVar5 * 2.480158728947673e-05 + -0.001388888888887411) *
                                           dVar5 + 0.0416666666666666) +
                                 dVar6 * dVar6 *
                                 ((2.087572321298175e-09 - dVar5 * 1.1359647557788195e-11) * dVar5 +
                                 -2.7557314351390663e-07)) - local_20 * dStack_18);
      }
      else {
        dVar4 = -(local_20 -
                 (local_20 * dVar5 * 0.16666666666666632 +
                 (dVar5 * (dStack_18 * 0.5 -
                          local_20 * dVar5 *
                          (dVar5 * dVar6 * (dVar5 * 1.58969099521155e-10 + -2.5050760253406863e-08)
                          + dVar5 * (dVar5 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                            0.00833333333332249)) - dStack_18)));
      }
    }
    else if (uVar2 == 2) {
      dVar4 = 1.0 - dVar5 * 0.5;
      dVar4 = -(dVar4 + ((1.0 - dVar4) - dVar5 * 0.5) +
                        (dVar5 * (dVar5 * ((dVar5 * 2.480158728947673e-05 + -0.001388888888887411) *
                                           dVar5 + 0.0416666666666666) +
                                 dVar6 * dVar6 *
                                 ((2.087572321298175e-09 - dVar5 * 1.1359647557788195e-11) * dVar5 +
                                 -2.7557314351390663e-07)) - local_20 * dStack_18));
    }
    else {
      dVar4 = local_20 -
              (local_20 * dVar5 * 0.16666666666666632 +
              (dVar5 * (dStack_18 * 0.5 -
                       local_20 * dVar5 *
                       (dVar5 * dVar6 * (dVar5 * 1.58969099521155e-10 + -2.5050760253406863e-08) +
                       dVar5 * (dVar5 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                       0.00833333333332249)) - dStack_18));
    }
  }
  else {
    dVar4 = param_1 - param_1;
  }
  auVar1._8_8_ = 0;
  auVar1._0_8_ = dVar4;
  return auVar1;
}

