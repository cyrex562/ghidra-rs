
double FUN_14000d2e0(double *param_1)

{
  double dVar1;
  
  dVar1 = param_1[1];
  if (((ulonglong)dVar1 & 0x24) != 0) {
    return *param_1;
  }
  if (((ulonglong)dVar1 & 8) != 0) {
    dVar1 = (double)FUN_140034140(*param_1);
    return dVar1;
  }
  if ((((ulonglong)dVar1 & 0x12) == 0) || (param_1[2] == 0.0)) {
    return 0.0;
  }
  dVar1 = (double)FUN_140034180((longlong)param_1);
  return dVar1;
}

