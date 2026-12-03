
ulonglong FUN_14001bbb0(ulonglong param_1,uint param_2)

{
  ulonglong uVar1;
  uint uVar2;
  float fVar3;
  float fVar4;
  
  fVar4 = (float)param_1;
  if ((param_2 & 1) == 0) {
    param_1 = 0x3f800000;
  }
  if (2 < param_2 + 1) {
    uVar1 = param_1 >> 0x20;
    fVar3 = (float)param_1;
    uVar2 = param_2;
    do {
      uVar2 = (int)uVar2 / 2;
      fVar4 = fVar4 * fVar4;
      if ((uVar2 & 1) != 0) {
        fVar3 = fVar3 * fVar4;
      }
      param_1 = CONCAT44((int)uVar1,fVar3);
    } while (2 < uVar2 + 1);
  }
  if ((int)param_2 < 0) {
    return (ulonglong)(uint)(1.0 / (float)param_1);
  }
  return param_1;
}

