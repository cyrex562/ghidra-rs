
double FUN_140001800(uint param_1,double *param_2)

{
  uint uVar1;
  longlong lVar2;
  double dVar3;
  
  dVar3 = 0.0;
  if (0 < (int)param_1) {
    if (7 < param_1) {
      uVar1 = param_1 & 0x7ffffff8;
      do {
        dVar3 = dVar3 + *param_2 + param_2[1] + param_2[2] + param_2[3] + param_2[4] + param_2[5] +
                param_2[6] + param_2[7];
        param_2 = param_2 + 8;
        uVar1 = uVar1 - 8;
      } while (uVar1 != 0);
      if ((param_1 & 7) == 0) {
        return dVar3;
      }
    }
    lVar2 = 0;
    do {
      dVar3 = dVar3 + param_2[lVar2];
      lVar2 = lVar2 + 1;
    } while ((param_1 & 7) != (uint)lVar2);
  }
  return dVar3;
}

