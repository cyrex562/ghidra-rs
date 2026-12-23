
double __cdecl cos(double param_1)

{
  uint uVar1;
  double dVar2;
  double dVar3;
  double dVar4;
  double in_stack_ffffffd0;
  double (*in_stack_ffffffd8) [2];
  uint uStack_1c;
  double local_18;
  double local_10;
  
  uStack_1c = (uint)((ulonglong)param_1 >> 0x20);
  uStack_1c = uStack_1c & 0x7fffffff;
  if (uStack_1c < 0x3fe921fc) {
    if (uStack_1c < 0x3e46a09e) {
      return 1.0;
    }
    dVar2 = param_1 * param_1;
    dVar3 = 1.0 - dVar2 * 0.5;
    return ((((dVar2 * -1.1359647557788195e-11 + 2.087572321298175e-09) * dVar2 +
             -2.7557314351390663e-07) * dVar2 * dVar2 * dVar2 * dVar2 +
            ((dVar2 * 2.480158728947673e-05 + -0.001388888888887411) * dVar2 + 0.0416666666666666) *
            dVar2) * dVar2 - param_1 * 0.0) + ((1.0 - dVar3) - dVar2 * 0.5) + dVar3;
  }
  if (0x7fefffff < uStack_1c) {
    return param_1 - param_1;
  }
  uVar1 = rem_pio2(in_stack_ffffffd0,in_stack_ffffffd8);
  dVar3 = local_18 * local_18;
  dVar2 = dVar3 * dVar3;
  switch(uVar1 & 3) {
  case 0:
    dVar4 = 1.0 - dVar3 * 0.5;
    return ((dVar2 * dVar2 *
             ((2.087572321298175e-09 - dVar3 * 1.1359647557788195e-11) * dVar3 +
             -2.7557314351390663e-07) +
            dVar3 * ((dVar3 * 2.480158728947673e-05 + -0.001388888888887411) * dVar3 +
                    0.0416666666666666)) * dVar3 - local_18 * local_10) +
           ((1.0 - dVar4) - dVar3 * 0.5) + dVar4;
  case 1:
    dVar2 = -(local_18 -
             (local_18 * dVar3 * 0.16666666666666632 +
             ((local_10 * 0.5 -
              ((dVar3 * 2.7557313707070068e-06 + -0.0001984126982985795) * dVar3 +
               0.00833333333332249 +
              dVar2 * dVar3 * (dVar3 * 1.58969099521155e-10 + -2.5050760253406863e-08)) *
              local_18 * dVar3) * dVar3 - local_10)));
    break;
  case 2:
    dVar4 = 1.0 - dVar3 * 0.5;
    return -(((dVar2 * dVar2 *
               ((2.087572321298175e-09 - dVar3 * 1.1359647557788195e-11) * dVar3 +
               -2.7557314351390663e-07) +
              dVar3 * ((dVar3 * 2.480158728947673e-05 + -0.001388888888887411) * dVar3 +
                      0.0416666666666666)) * dVar3 - local_18 * local_10) +
             ((1.0 - dVar4) - dVar3 * 0.5) + dVar4);
  case 3:
    dVar2 = local_18 -
            (local_18 * dVar3 * 0.16666666666666632 +
            ((local_10 * 0.5 -
             ((dVar3 * 2.7557313707070068e-06 + -0.0001984126982985795) * dVar3 +
              0.00833333333332249 +
             dVar2 * dVar3 * (dVar3 * 1.58969099521155e-10 + -2.5050760253406863e-08)) *
             local_18 * dVar3) * dVar3 - local_10));
  }
  return dVar2;
}

