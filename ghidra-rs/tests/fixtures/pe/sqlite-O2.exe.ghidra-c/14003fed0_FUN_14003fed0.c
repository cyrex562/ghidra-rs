
uint FUN_14003fed0(double *param_1,uint param_2)

{
  double dVar1;
  
  dVar1 = param_1[1];
  if (((ulonglong)dVar1 & 0x24) == 0) {
    if (((ulonglong)dVar1 & 1) == 0) {
      if (((ulonglong)dVar1 & 8) == 0) {
        if (((ulonglong)dVar1 & 0x12) == 0) {
          dVar1 = 0.0;
        }
        else {
          dVar1 = FUN_140033c00((longlong)param_1);
        }
      }
      else {
        dVar1 = *param_1;
      }
      param_2 = -(uint)(dVar1 != 0.0) & 1;
    }
  }
  else {
    param_2 = (uint)(*param_1 != 0.0);
  }
  return param_2;
}

