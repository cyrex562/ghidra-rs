
double FUN_140001180(longlong param_1,uint param_2)

{
  double *pdVar1;
  longlong lVar2;
  ulonglong uVar3;
  uint uVar4;
  double dVar5;
  
  if ((int)param_2 < 1) {
    dVar5 = 0.0;
  }
  else {
    uVar3 = 0;
    if (param_2 == 1) {
      dVar5 = 0.0;
    }
    else {
      pdVar1 = (double *)(param_1 + 8);
      dVar5 = 0.0;
      uVar4 = 1;
      lVar2 = 0;
      do {
        dVar5 = *pdVar1 * (double)(&DAT_14002b310)[uVar4 % 5] +
                pdVar1[-1] * (double)(&DAT_14002b310)[(uint)((int)uVar3 + (int)(uVar3 / 5) * -5)] +
                dVar5;
        pdVar1 = pdVar1 + 2;
        uVar4 = uVar4 + 2;
        lVar2 = lVar2 + -2;
        uVar3 = (ulonglong)((int)uVar3 + 2);
      } while (-lVar2 != (ulonglong)(param_2 & 0x7ffffffe));
      if ((param_2 & 1) == 0) {
        return dVar5;
      }
      uVar3 = -lVar2;
    }
    dVar5 = *(double *)(param_1 + uVar3 * 8) *
            (double)(&DAT_14002b310)[(int)uVar3 + (uint)(uVar3 * 0xcccccccd >> 0x22) * -5] + dVar5;
  }
  return dVar5;
}

