
undefined4 FUN_0041556e(undefined4 param_1,uint param_2)

{
  double in_d0;
  
  if (NAN(in_d0)) {
    return param_1;
  }
  if (!NAN((double)CONCAT44(param_2,param_1)) && !NAN((double)CONCAT44(param_2,param_1))) {
    if ((int)(param_2 ^ (uint)((ulonglong)in_d0 >> 0x20)) < 0) {
      if ((longlong)in_d0 < 0) {
        in_d0 = (double)CONCAT44(param_2,param_1);
      }
      return SUB84(in_d0,0);
    }
    if (in_d0 < (double)CONCAT44(param_2,param_1)) {
      in_d0 = (double)CONCAT44(param_2,param_1);
    }
  }
  return SUB84(in_d0,0);
}

