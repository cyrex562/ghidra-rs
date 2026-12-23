
undefined1 __cdecl __powixf2(float10 *param_1,float10 *param_2,int param_3)

{
  uint uVar1;
  float10 fVar2;
  float10 fVar3;
  float10 fVar4;
  
  fVar2 = *param_2;
  fVar3 = fVar2;
  if ((param_3 & 1U) == 0) {
    fVar3 = (float10)1;
  }
  if (2 < param_3 + 1U) {
    fVar4 = fVar3;
    uVar1 = param_3;
    do {
      uVar1 = (int)uVar1 / 2;
      fVar2 = fVar2 * fVar2;
      fVar3 = fVar4 * fVar2;
      if ((uVar1 & 1) == 0) {
        fVar3 = fVar4;
      }
      fVar4 = fVar3;
    } while (2 < uVar1 + 1);
  }
  if (param_3 < 0) {
    *param_1 = (float10)1 / fVar3;
    return (char)param_1;
  }
  *param_1 = fVar3;
  return (char)param_1;
}

