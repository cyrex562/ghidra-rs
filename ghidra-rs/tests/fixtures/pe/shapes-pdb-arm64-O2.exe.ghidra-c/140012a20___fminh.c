
float2 __fminh(float2 param_1,float2 param_2)

{
  bool bVar1;
  float2 fVar2;
  
  fVar2 = param_2;
  if (!NAN((float)param_1)) {
    if (NAN((float)param_2)) {
      return param_1;
    }
    if ((short)((ushort)param_2 ^ (ushort)param_1) < 0) {
      bVar1 = (short)param_1 < 0;
    }
    else {
      bVar1 = (float)param_1 < (float)param_2;
    }
    fVar2 = param_1;
    if (!bVar1) {
      fVar2 = param_2;
    }
  }
  return fVar2;
}

