
undefined1 __cdecl sincos(double param_1,double *param_2,double *param_3)

{
  uint uVar1;
  uint uVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double local_58;
  double local_50;
  
  uVar1 = (uint)((ulonglong)param_1 >> 0x20) & 0x7fffffff;
  if (uVar1 < 0x3fe921fc) {
    if (uVar1 < 0x3e46a09e) {
      dVar3 = param_1;
      if (uVar1 < 0x100000) {
        dVar4 = 1.0;
      }
      else {
        dVar4 = 1.0;
      }
    }
    else {
      dVar4 = param_1 * param_1;
      dVar5 = dVar4 * dVar4;
      dVar3 = ((dVar4 * (dVar4 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                0.00833333333332249 +
               dVar4 * dVar5 * (dVar4 * 1.58969099521155e-10 + -2.5050760253406863e-08)) * dVar4 +
              -0.16666666666666632) * param_1 * dVar4 + param_1;
      dVar6 = 1.0 - dVar4 * 0.5;
      dVar4 = ((((dVar4 * -1.1359647557788195e-11 + 2.087572321298175e-09) * dVar4 +
                -2.7557314351390663e-07) * dVar5 * dVar5 +
               ((dVar4 * 2.480158728947673e-05 + -0.001388888888887411) * dVar4 + 0.0416666666666666
               ) * dVar4) * dVar4 - param_1 * 0.0) + ((1.0 - dVar6) - dVar4 * 0.5) + dVar6;
    }
  }
  else if (uVar1 < 0x7ff00000) {
    uVar2 = rem_pio2(param_1,(double (*) [2])&local_58);
    dVar4 = local_58 * local_58;
    dVar6 = dVar4 * dVar4;
    dVar5 = local_58 -
            (local_58 * dVar4 * 0.16666666666666632 +
            ((local_50 * 0.5 -
             (dVar4 * (dVar4 * 2.7557313707070068e-06 + -0.0001984126982985795) +
              0.00833333333332249 +
             dVar4 * dVar6 * (dVar4 * 1.58969099521155e-10 + -2.5050760253406863e-08)) *
             local_58 * dVar4) * dVar4 - local_50));
    dVar3 = 1.0 - dVar4 * 0.5;
    dVar3 = ((((dVar4 * -1.1359647557788195e-11 + 2.087572321298175e-09) * dVar4 +
              -2.7557314351390663e-07) * dVar6 * dVar6 +
             ((dVar4 * 2.480158728947673e-05 + -0.001388888888887411) * dVar4 + 0.0416666666666666)
             * dVar4) * dVar4 - local_58 * local_50) + ((1.0 - dVar3) - dVar4 * 0.5) + dVar3;
    uVar1 = (&switchD_14000e79a::switchdataD_1400333b8)[uVar2 & 3] + 0x400333b8;
    dVar4 = dVar3;
    switch(uVar2 & 3) {
    case 1:
      dVar4 = -dVar5;
      break;
    case 2:
      dVar4 = -dVar3;
      dVar5 = -dVar5;
    case 0:
      dVar3 = dVar5;
      break;
    case 3:
      dVar3 = -dVar3;
      dVar4 = dVar5;
    }
  }
  else {
    dVar3 = param_1 - param_1;
    dVar4 = dVar3;
  }
  *param_2 = dVar3;
  *param_3 = dVar4;
  return (char)uVar1;
}

