
ulonglong FUN_140013e50(ulonglong param_1,ulonglong param_2)

{
  ushort uVar1;
  ushort uVar2;
  float fVar3;
  float fVar4;
  
  fVar3 = (float)FUN_1400265a0();
  if (!NAN(fVar3)) {
    fVar3 = (float)FUN_1400265a0();
    if (NAN(fVar3)) {
      param_2 = param_1;
    }
    else {
      uVar2 = (ushort)param_1;
      uVar1 = (ushort)param_2;
      if ((short)(uVar1 ^ uVar2) < 0) {
        if ((short)uVar2 < 0) {
          uVar2 = uVar1;
        }
      }
      else {
        fVar3 = (float)FUN_1400265a0();
        fVar4 = (float)FUN_1400265a0();
        if (fVar3 < fVar4) {
          uVar2 = uVar1;
        }
      }
      param_2 = param_2 & 0xffffffffffff0000 | (ulonglong)uVar2;
    }
  }
  return param_2;
}

