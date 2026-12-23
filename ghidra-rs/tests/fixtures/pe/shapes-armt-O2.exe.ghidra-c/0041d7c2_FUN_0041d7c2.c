
float FUN_0041d7c2(float param_1,uint param_2)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  
  fVar2 = param_1;
  if ((param_2 & 1) == 0) {
    fVar2 = 1.0;
  }
  if (2 < param_2 + 1) {
    uVar1 = param_2;
    fVar3 = fVar2;
    do {
      param_1 = param_1 * param_1;
      uVar1 = (int)uVar1 / 2;
      fVar2 = fVar3 * param_1;
      if ((uVar1 & 1) == 0) {
        fVar2 = fVar3;
      }
      fVar3 = fVar2;
    } while (2 < uVar1 + 1);
  }
  if ((int)param_2 < 0) {
    fVar2 = 1.0 / fVar2;
  }
  return fVar2;
}

