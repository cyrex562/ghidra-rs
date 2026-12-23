
undefined1 __cdecl __fminx(float10 *param_1,float10 *param_2,float10 *param_3)

{
  float10 fVar1;
  float10 fVar2;
  float10 fVar3;
  ushort uStack_20;
  ushort uStack_10;
  
  fVar1 = *param_2;
  fVar2 = *param_3;
  fVar3 = fVar2;
  if ((NAN(fVar1)) || (fVar3 = fVar1, NAN(fVar2))) {
    *param_1 = fVar3;
    return (char)param_1;
  }
  uStack_20 = (ushort)((unkuint10)fVar1 >> 0x40);
  uStack_10 = (ushort)((unkuint10)fVar2 >> 0x40);
  if ((short)(uStack_10 ^ uStack_20) < 0) {
    if ((short)uStack_20 < 0) {
      fVar2 = fVar1;
    }
  }
  else if (fVar1 < fVar2) {
    fVar2 = fVar1;
  }
  *param_1 = fVar2;
  return (char)param_1;
}

