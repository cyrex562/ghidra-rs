
double FUN_14000d230(double *param_1)

{
  double dVar1;
  
  dVar1 = param_1[1];
  if (((ulonglong)dVar1 & 8) != 0) {
    return *param_1;
  }
  if (((ulonglong)dVar1 & 0x24) != 0) {
    return (double)(longlong)*param_1;
  }
  if (((ulonglong)dVar1 & 0x12) == 0) {
    return 0.0;
  }
  dVar1 = FUN_140033c00((longlong)param_1);
  return dVar1;
}

