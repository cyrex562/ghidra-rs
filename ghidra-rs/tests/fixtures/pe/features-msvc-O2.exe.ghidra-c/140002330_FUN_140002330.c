
double FUN_140002330(longlong param_1,int param_2)

{
  longlong lVar1;
  uint uVar2;
  uint uVar3;
  double dVar4;
  
  uVar3 = 0;
  dVar4 = 0.0;
  if (3 < param_2) {
    uVar2 = uVar3;
    do {
      lVar1 = (longlong)(int)uVar2;
      uVar3 = uVar2 + 4;
      dVar4 = *(double *)(&DAT_1400042a0 + (longlong)(int)(uVar2 + ((uVar2 + 1) / 5) * -5 + 1) * 8)
              * *(double *)(param_1 + 8 + lVar1 * 8) +
              *(double *)(&DAT_1400042a0 + (longlong)(int)(uVar2 % 5) * 8) *
              *(double *)(param_1 + lVar1 * 8) + dVar4 +
              *(double *)(&DAT_1400042a0 + (longlong)(int)(uVar2 + ((uVar2 + 2) / 5) * -5 + 2) * 8)
              * *(double *)(param_1 + 0x10 + lVar1 * 8) +
              *(double *)(&DAT_1400042a0 + (longlong)(int)(uVar2 + ((uVar2 + 3) / 5) * -5 + 3) * 8)
              * *(double *)(param_1 + 0x18 + lVar1 * 8);
      uVar2 = uVar3;
    } while ((int)uVar3 < param_2 + -3);
  }
  for (; (int)uVar3 < param_2; uVar3 = uVar3 + 1) {
    dVar4 = dVar4 + *(double *)(&DAT_1400042a0 + (longlong)(int)(uVar3 % 5) * 8) *
                    *(double *)(param_1 + (longlong)(int)uVar3 * 8);
  }
  return dVar4;
}

