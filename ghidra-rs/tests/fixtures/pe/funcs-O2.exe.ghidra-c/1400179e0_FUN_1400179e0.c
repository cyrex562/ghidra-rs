
double FUN_1400179e0(undefined8 param_1)

{
  double dVar1;
  uint uVar2;
  double in_XMM0_Qa;
  double dVar3;
  double dVar4;
  double local_40;
  double local_38;
  
  uVar2 = (uint)((ulonglong)in_XMM0_Qa >> 0x20) & 0x7fffffff;
  if (uVar2 < 0x3fe921fc) {
    if (uVar2 < 0x3e46a09e) {
      return 1.0;
    }
    dVar3 = in_XMM0_Qa * in_XMM0_Qa;
    dVar4 = 1.0 - dVar3 * 0.5;
    return ((((dVar3 * -1.1359647557788195e-11 + 2.087572321298175e-09) * dVar3 +
             -2.7557314351390663e-07) * dVar3 * dVar3 * dVar3 * dVar3 +
            ((dVar3 * 2.480158728947673e-05 + -0.001388888888887411) * dVar3 + 0.0416666666666666) *
            dVar3) * dVar3 - in_XMM0_Qa * 0.0) + ((1.0 - dVar4) - dVar3 * 0.5) + dVar4;
  }
  if (0x7fefffff < uVar2) {
    return in_XMM0_Qa - in_XMM0_Qa;
  }
  uVar2 = FUN_14000b020(param_1,&local_40);
  dVar4 = local_40 * local_40;
  dVar3 = dVar4 * dVar4;
  switch(uVar2 & 3) {
  case 0:
    dVar1 = 1.0 - dVar4 * 0.5;
    return ((dVar3 * dVar3 *
             ((2.087572321298175e-09 - dVar4 * 1.1359647557788195e-11) * dVar4 +
             -2.7557314351390663e-07) +
            dVar4 * ((dVar4 * 2.480158728947673e-05 + -0.001388888888887411) * dVar4 +
                    0.0416666666666666)) * dVar4 - local_40 * local_38) +
           ((1.0 - dVar1) - dVar4 * 0.5) + dVar1;
  case 1:
    local_40 = -(local_40 -
                (local_40 * dVar4 * 0.16666666666666632 +
                ((local_38 * 0.5 -
                 ((dVar4 * 2.7557313707070068e-06 + -0.0001984126982985795) * dVar4 +
                  0.00833333333332249 +
                 dVar3 * dVar4 * (dVar4 * 1.58969099521155e-10 + -2.5050760253406863e-08)) *
                 local_40 * dVar4) * dVar4 - local_38)));
    break;
  case 2:
    dVar1 = 1.0 - dVar4 * 0.5;
    return -(((dVar3 * dVar3 *
               ((2.087572321298175e-09 - dVar4 * 1.1359647557788195e-11) * dVar4 +
               -2.7557314351390663e-07) +
              dVar4 * ((dVar4 * 2.480158728947673e-05 + -0.001388888888887411) * dVar4 +
                      0.0416666666666666)) * dVar4 - local_40 * local_38) +
             ((1.0 - dVar1) - dVar4 * 0.5) + dVar1);
  case 3:
    local_40 = local_40 -
               (local_40 * dVar4 * 0.16666666666666632 +
               ((local_38 * 0.5 -
                ((dVar4 * 2.7557313707070068e-06 + -0.0001984126982985795) * dVar4 +
                 0.00833333333332249 +
                dVar3 * dVar4 * (dVar4 * 1.58969099521155e-10 + -2.5050760253406863e-08)) *
                local_40 * dVar4) * dVar4 - local_38));
  }
  return local_40;
}

