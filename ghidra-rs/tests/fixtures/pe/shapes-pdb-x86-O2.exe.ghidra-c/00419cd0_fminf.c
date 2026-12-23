
float __cdecl fminf(float param_1,float param_2)

{
  float fVar1;
  
  if (!NAN(param_1)) {
    fVar1 = param_1;
    if (!NAN(param_2)) {
      if ((int)((uint)param_2 ^ (uint)param_1) < 0) {
        fVar1 = param_1;
        if (-1 < (int)param_1) {
          fVar1 = param_2;
        }
      }
      else {
        fVar1 = param_1;
        if (param_2 <= param_1) {
          fVar1 = param_2;
        }
      }
    }
    param_2 = fVar1;
  }
  return param_2;
}

