
uint FUN_180012afc(uint param_1,uint param_2)

{
  bool bVar1;
  float fVar2;
  
  fVar2 = (float)(float2)param_1;
  if (!NAN(fVar2)) {
    if (NAN((float)(float2)param_2)) {
      return param_1;
    }
    if (((param_2 ^ param_1) >> 0xf & 1) == 0) {
      bVar1 = fVar2 < (float)(float2)param_2;
    }
    else {
      bVar1 = (short)(float2)param_1 < 0;
    }
    if (!bVar1) {
      param_2 = param_1;
    }
  }
  return param_2;
}

