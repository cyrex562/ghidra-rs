
undefined1 __cdecl __floorx(float10 *param_1,float10 *param_2)

{
  float10 fVar1;
  undefined1 uVar2;
  float10 fVar3;
  float10 fVar4;
  ushort uStack_20;
  
  fVar4 = *param_2;
  uStack_20 = (ushort)((unkuint10)fVar4 >> 0x40);
  fVar1 = (float10)0;
  uVar2 = SUB81(param_1,0);
  if (!(fVar1 == fVar4 || 0x403d < (uStack_20 & 0x7fff))) {
    fVar3 = (float10)-9.223372e+18 + fVar4 + (float10)9.223372e+18;
    if (-1 < (short)uStack_20) {
      fVar3 = fVar4 + (float10)9.223372e+18 + (float10)-9.223372e+18;
    }
    fVar3 = fVar3 - fVar4;
    if ((uStack_20 & 0x7fff) < 0x3fff) {
      fVar4 = -(float10)1;
      if (-1 < (short)uStack_20) {
        fVar4 = fVar1;
      }
      *param_1 = fVar4;
      return uVar2;
    }
    fVar4 = fVar3 + fVar4;
    if (fVar1 < fVar3) {
      *param_1 = -(float10)1 + fVar4;
      return uVar2;
    }
  }
  *param_1 = fVar4;
  return uVar2;
}

