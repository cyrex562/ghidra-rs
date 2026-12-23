
float FUN_140018b48(float param_1,uint param_2)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  
  fVar3 = 1.0;
  if ((param_2 & 1) != 0) {
    fVar3 = param_1;
  }
  if (2 < param_2 + 1) {
    uVar1 = param_2;
    do {
      param_1 = param_1 * param_1;
      uVar1 = (int)uVar1 / 2;
      if ((uVar1 & 1) != 0) {
        fVar3 = fVar3 * param_1;
      }
    } while (2 < uVar1 + 1);
  }
  fVar2 = 1.0 / fVar3;
  if (-1 < (int)param_2) {
    fVar2 = fVar3;
  }
  return fVar2;
}

