
longdouble weighted(int param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  double dVar3;
  
  if ((int)param_2 < 1) {
    dVar3 = 0.0;
  }
  else {
    if (param_2 == 1) {
      dVar3 = 0.0;
      uVar1 = 0;
    }
    else {
      dVar3 = 0.0;
      uVar1 = 0;
      uVar2 = 1;
      do {
        dVar3 = *(double *)(param_1 + 8 + uVar1 * 8) *
                *(double *)
                 ((int)&DAT_00010678 +
                 uVar1 * 8 + ((int)((ulonglong)uVar2 * 0xcccccccd >> 0x20) * 2 & 0xfffffff8U) * -5)
                + *(double *)(param_1 + uVar1 * 8) *
                  *(double *)
                   ((int)&weights +
                   uVar1 * 8 + ((int)((ulonglong)uVar1 * 0xcccccccd >> 0x20) * 2 & 0xfffffff8U) * -5
                   ) + dVar3;
        uVar1 = uVar1 + 2;
        uVar2 = uVar2 + 2;
      } while ((param_2 & 0x7ffffffe) != uVar1);
      if ((param_2 & 1) == 0) goto LAB_0001239a;
    }
    dVar3 = *(double *)(param_1 + uVar1 * 8) * (double)(&weights)[uVar1 % 5] + dVar3;
  }
LAB_0001239a:
  return (longdouble)dVar3;
}

