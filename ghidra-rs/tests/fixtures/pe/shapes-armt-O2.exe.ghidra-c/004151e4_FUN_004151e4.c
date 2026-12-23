
float FUN_004151e4(float param_1,float param_2)

{
  bool bVar1;
  
  if (!NAN(param_1)) {
    if (NAN(param_2)) {
      param_2 = param_1;
    }
    else {
      if ((int)((uint)param_2 ^ (uint)param_1) < 0) {
        bVar1 = (int)param_1 < 0;
      }
      else {
        bVar1 = param_1 < param_2;
      }
      if (bVar1) {
        param_2 = param_1;
      }
    }
  }
  return param_2;
}

