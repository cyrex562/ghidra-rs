
float FUN_140012348(float param_1,float param_2)

{
  bool bVar1;
  float fVar2;
  
  fVar2 = param_2;
  if (!NAN(param_1)) {
    if (NAN(param_2)) {
      return param_1;
    }
    if ((int)((uint)param_2 ^ (uint)param_1) < 0) {
      bVar1 = (int)param_1 < 0;
    }
    else {
      bVar1 = param_1 < param_2;
    }
    fVar2 = param_1;
    if (!bVar1) {
      fVar2 = param_2;
    }
  }
  return fVar2;
}

