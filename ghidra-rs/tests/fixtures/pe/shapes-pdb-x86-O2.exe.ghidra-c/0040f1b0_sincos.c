
undefined1 __cdecl sincos(double param_1,double *param_2,double *param_3)

{
  double dVar1;
  double dVar2;
  double dVar3;
  double dVar4;
  double in_stack_ffffffc8;
  double (*in_stack_ffffffd0) [2];
  uint uStack_24;
  double local_20;
  double local_18;
  
  uStack_24 = (uint)((ulonglong)param_1 >> 0x20);
  uStack_24 = uStack_24 & 0x7fffffff;
  if (uStack_24 < 0x3fe921fc) {
    if (uStack_24 < 0x3e46a09e) {
      dVar1 = param_1;
      if (uStack_24 < 0x100000) {
        dVar2 = 1.0;
      }
      else {
        dVar2 = 1.0;
      }
    }
    else {
      dVar2 = param_1 * param_1;
      dVar3 = dVar2 * dVar2;
      dVar1 = ((dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
                0.00833333333332249 +
               dVar2 * dVar3 * (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08)) * dVar2 +
              -0.16666666666666632) * param_1 * dVar2 + param_1;
      dVar4 = 1.0 - dVar2 * 0.5;
      dVar2 = ((((dVar2 * -1.1359647557788195e-11 + 2.087572321298175e-09) * dVar2 +
                -2.7557314351390663e-07) * dVar3 * dVar3 +
               ((dVar2 * 2.480158728947673e-05 + -0.001388888888887411) * dVar2 + 0.0416666666666666
               ) * dVar2) * dVar2 - param_1 * 0.0) + ((1.0 - dVar4) - dVar2 * 0.5) + dVar4;
    }
  }
  else if (uStack_24 < 0x7ff00000) {
    uStack_24 = rem_pio2(in_stack_ffffffc8,in_stack_ffffffd0);
    uStack_24 = uStack_24 & 3;
    dVar2 = local_20 * local_20;
    dVar4 = dVar2 * dVar2;
    dVar3 = local_20 -
            (local_20 * dVar2 * 0.16666666666666632 +
            ((local_18 * 0.5 -
             (dVar2 * (dVar2 * 2.7557313707070068e-06 + -0.0001984126982985795) +
              0.00833333333332249 +
             dVar2 * dVar4 * (dVar2 * 1.58969099521155e-10 + -2.5050760253406863e-08)) *
             local_20 * dVar2) * dVar2 - local_18));
    dVar1 = 1.0 - dVar2 * 0.5;
    dVar1 = ((((dVar2 * -1.1359647557788195e-11 + 2.087572321298175e-09) * dVar2 +
              -2.7557314351390663e-07) * dVar4 * dVar4 +
             ((dVar2 * 2.480158728947673e-05 + -0.001388888888887411) * dVar2 + 0.0416666666666666)
             * dVar2) * dVar2 - local_20 * local_18) + ((1.0 - dVar1) - dVar2 * 0.5) + dVar1;
    dVar2 = dVar1;
    switch(uStack_24) {
    case 1:
      dVar2 = -dVar3;
      break;
    case 2:
      dVar2 = -dVar1;
      dVar3 = -dVar3;
    case 0:
      dVar1 = dVar3;
      break;
    case 3:
      dVar1 = -dVar1;
      dVar2 = dVar3;
    }
  }
  else {
    dVar1 = param_1 - param_1;
    dVar2 = dVar1;
  }
  *param_2 = dVar1;
  *param_3 = dVar2;
  return (char)uStack_24;
}

