
void FUN_140017830(float10 *param_1,float10 *param_2)

{
  float10 fVar1;
  float10 fVar2;
  float10 fVar3;
  ushort uStack_20;
  
  fVar3 = *param_2;
  uStack_20 = (ushort)((unkuint10)fVar3 >> 0x40);
  fVar1 = (float10)0;
  if (!(fVar1 == fVar3 || 0x403d < (uStack_20 & 0x7fff))) {
    fVar2 = (float10)-9.223372e+18 + fVar3 + (float10)9.223372e+18;
    if (-1 < (short)uStack_20) {
      fVar2 = fVar3 + (float10)9.223372e+18 + (float10)-9.223372e+18;
    }
    fVar2 = fVar2 - fVar3;
    if ((uStack_20 & 0x7fff) < 0x3fff) {
      fVar3 = -(float10)1;
      if (-1 < (short)uStack_20) {
        fVar3 = fVar1;
      }
      *param_1 = fVar3;
      return;
    }
    fVar3 = fVar2 + fVar3;
    if (fVar1 < fVar2) {
      *param_1 = -(float10)1 + fVar3;
      return;
    }
  }
  *param_1 = fVar3;
  return;
}

