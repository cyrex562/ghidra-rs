
uint FUN_140012a20(uint param_1,uint param_2)

{
  bool bVar1;
  uint uVar2;
  float fVar3;
  
  fVar3 = (float)(float2)param_1;
  uVar2 = param_2;
  if (!NAN(fVar3)) {
    if (NAN((float)(float2)param_2)) {
      return param_1;
    }
    if (((param_2 ^ param_1) >> 0xf & 1) == 0) {
      bVar1 = fVar3 < (float)(float2)param_2;
    }
    else {
      bVar1 = (short)(float2)param_1 < 0;
    }
    uVar2 = param_1;
    if (!bVar1) {
      uVar2 = param_2;
    }
  }
  return uVar2;
}

