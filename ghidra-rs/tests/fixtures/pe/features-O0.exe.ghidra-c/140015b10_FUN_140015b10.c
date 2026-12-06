
undefined8 FUN_140015b10(undefined8 param_1,undefined8 param_2)

{
  undefined8 uVar1;
  float fVar2;
  float fVar3;
  
  fVar3 = (float)param_2;
  fVar2 = (float)param_1;
  uVar1 = param_2;
  if ((!NAN(fVar2)) && (uVar1 = param_1, !NAN(fVar3))) {
    if ((int)((uint)fVar3 ^ (uint)fVar2) < 0) {
      uVar1 = param_1;
      if (-1 < (int)fVar2) {
        uVar1 = param_2;
      }
    }
    else {
      if (fVar3 <= fVar2) {
        fVar2 = fVar3;
      }
      uVar1 = CONCAT44((int)((ulonglong)param_1 >> 0x20),fVar2);
    }
  }
  return uVar1;
}

