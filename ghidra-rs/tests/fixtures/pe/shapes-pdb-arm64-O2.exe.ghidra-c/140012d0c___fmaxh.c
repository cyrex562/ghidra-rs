
float2 __fmaxh(float2 param_1,float2 param_2)

{
  bool bVar1;
  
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
    if (!bVar1) {
      param_2 = param_1;
    }
  }
  return param_2;
}

