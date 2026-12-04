
double FUN_14000fcb0(double param_1)

{
  uint uVar1;
  undefined8 in_RCX;
  double dVar2;
  double dVar3;
  double dVar4;
  double local_48;
  double local_40;
  
  uVar1 = (uint)((ulonglong)param_1 >> 0x20) & 0x7fffffff;
  if (uVar1 < 0x3fe921fc) {
    if (uVar1 < 0x3e500000) {
      return param_1;
    }
    dVar2 = param_1 * param_1;
    return param_1 + ((dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                       0.00833333333332249 +
                      dVar2 * dVar2 * dVar2 *
                      (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08)) * dVar2 +
                     -0.16666666666666632) * param_1 * dVar2;
  }
  if (0x7fefffff < uVar1) {
    return param_1 - param_1;
  }
  uVar1 = FUN_14000bdf0(in_RCX,&local_48);
  dVar2 = local_48 * local_48;
  dVar3 = dVar2 * dVar2;
  switch(uVar1 & 3) {
  case 0:
    return local_48 -
           (local_48 * dVar2 * 0.16666666666666632 +
           ((local_40 * 0.5 -
            ((dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) * dVar2 + 0.00833333333332249
            + dVar3 * dVar2 * (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08)) *
            local_48 * dVar2) * dVar2 - local_40));
  case 1:
    dVar4 = 1.0 - dVar2 * 0.5;
    dVar4 = ((dVar3 * dVar3 *
              ((2.087572321298175e-09 - dVar2 * 1.1359647557788195e-11) * dVar2 +
              -2.7557314351390663e-07) +
             dVar2 * ((dVar2 * 2.480158728947673e-05 + -0.001388888888887411) * dVar2 +
                     0.0416666666666666)) * dVar2 - local_48 * local_40) +
            ((1.0 - dVar4) - dVar2 * 0.5) + dVar4;
    break;
  case 2:
    return -(local_48 -
            (local_48 * dVar2 * 0.16666666666666632 +
            ((local_40 * 0.5 -
             ((dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) * dVar2 +
              0.00833333333332249 +
             dVar3 * dVar2 * (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08)) *
             local_48 * dVar2) * dVar2 - local_40)));
  case 3:
    dVar4 = 1.0 - dVar2 * 0.5;
    dVar4 = -(((dVar3 * dVar3 *
                ((2.087572321298175e-09 - dVar2 * 1.1359647557788195e-11) * dVar2 +
                -2.7557314351390663e-07) +
               dVar2 * ((dVar2 * 2.480158728947673e-05 + -0.001388888888887411) * dVar2 +
                       0.0416666666666666)) * dVar2 - local_48 * local_40) +
              ((1.0 - dVar4) - dVar2 * 0.5) + dVar4);
  }
  return dVar4;
}

