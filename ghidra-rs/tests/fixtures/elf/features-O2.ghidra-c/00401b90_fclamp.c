
undefined8 fclamp(float param_1,undefined8 param_2,undefined8 param_3)

{
  float fVar1;
  undefined4 uVar2;
  
  fVar1 = (float)param_2;
  uVar2 = (int)((ulong)param_2 >> 0x20);
  if (fVar1 <= param_1) {
    fVar1 = (float)param_3;
    if (param_1 <= (float)param_3) {
      fVar1 = param_1;
    }
    uVar2 = (int)((ulong)param_3 >> 0x20);
  }
  return CONCAT44(uVar2,fVar1);
}

