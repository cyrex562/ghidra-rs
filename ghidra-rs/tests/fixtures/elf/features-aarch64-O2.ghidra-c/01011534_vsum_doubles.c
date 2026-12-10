
undefined1  [16] vsum_doubles(int param_1,long *param_2)

{
  uint uVar1;
  uint uVar2;
  double *pdVar3;
  double dVar4;
  undefined1 auVar5 [16];
  
  dVar4 = 0.0;
  if (0 < param_1) {
    uVar2 = *(uint *)((long)param_2 + 0x1c);
    do {
      if ((int)uVar2 < 0) {
        uVar1 = uVar2 + 0x10;
        *(uint *)((long)param_2 + 0x1c) = uVar1;
        if (0xfffffff0 < uVar2) goto LAB_01011580;
        pdVar3 = (double *)(param_2[2] + (long)(int)uVar2);
        uVar2 = uVar1;
      }
      else {
        uVar1 = uVar2;
LAB_01011580:
        pdVar3 = (double *)*param_2;
        *param_2 = (long)(pdVar3 + 1);
        uVar2 = uVar1;
      }
      param_1 = param_1 + -1;
      dVar4 = dVar4 + *pdVar3;
    } while (param_1 != 0);
  }
  auVar5._8_8_ = 0;
  auVar5._0_8_ = dVar4;
  return auVar5;
}

