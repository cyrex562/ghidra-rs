
void FUN_14000d9e0(undefined8 param_1,double *param_2,double *param_3)

{
  uint uVar1;
  double in_XMM0_Qa;
  double dVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double local_58;
  double local_50;
  
  uVar1 = (uint)((ulonglong)in_XMM0_Qa >> 0x20) & 0x7fffffff;
  if (uVar1 < 0x3fe921fc) {
    if (uVar1 < 0x3e46a09e) {
      dVar2 = in_XMM0_Qa;
      if (uVar1 < 0x100000) {
        dVar3 = 1.0;
      }
      else {
        dVar3 = 1.0;
      }
    }
    else {
      dVar3 = in_XMM0_Qa * in_XMM0_Qa;
      dVar4 = dVar3 * dVar3;
      dVar2 = ((dVar3 * (dVar3 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                0.00833333333332249 +
               dVar3 * dVar4 * (dVar3 * 1.58969099521155e-10 + -2.5050760253406863e-08)) * dVar3 +
              -0.16666666666666632) * in_XMM0_Qa * dVar3 + in_XMM0_Qa;
      dVar5 = 1.0 - dVar3 * 0.5;
      dVar3 = ((((dVar3 * -1.1359647557788195e-11 + 2.087572321298175e-09) * dVar3 +
                -2.7557314351390663e-07) * dVar4 * dVar4 +
               ((dVar3 * 2.480158728947673e-05 + -0.001388888888887411) * dVar3 + 0.0416666666666666
               ) * dVar3) * dVar3 - in_XMM0_Qa * 0.0) + ((1.0 - dVar5) - dVar3 * 0.5) + dVar5;
    }
  }
  else if (uVar1 < 0x7ff00000) {
    uVar1 = FUN_14000b020(param_1,&local_58);
    dVar3 = local_58 * local_58;
    dVar5 = dVar3 * dVar3;
    dVar4 = local_58 -
            (local_58 * dVar3 * 0.16666666666666632 +
            ((local_50 * 0.5 -
             (dVar3 * (dVar3 * 2.7557313707070068e-06 + -0.0001984126982985795) +
              0.00833333333332249 +
             dVar3 * dVar5 * (dVar3 * 1.58969099521155e-10 + -2.5050760253406863e-08)) *
             local_58 * dVar3) * dVar3 - local_50));
    dVar2 = 1.0 - dVar3 * 0.5;
    dVar2 = ((((dVar3 * -1.1359647557788195e-11 + 2.087572321298175e-09) * dVar3 +
              -2.7557314351390663e-07) * dVar5 * dVar5 +
             ((dVar3 * 2.480158728947673e-05 + -0.001388888888887411) * dVar3 + 0.0416666666666666)
             * dVar3) * dVar3 - local_58 * local_50) + ((1.0 - dVar2) - dVar3 * 0.5) + dVar2;
    dVar3 = dVar2;
    switch(uVar1 & 3) {
    case 1:
      dVar3 = -dVar4;
      break;
    case 2:
      dVar3 = -dVar2;
      dVar4 = -dVar4;
    case 0:
      dVar2 = dVar4;
      break;
    case 3:
      dVar2 = -dVar2;
      dVar3 = dVar4;
    }
  }
  else {
    dVar2 = in_XMM0_Qa - in_XMM0_Qa;
    dVar3 = dVar2;
  }
  *param_2 = dVar2;
  *param_3 = dVar3;
  return;
}

