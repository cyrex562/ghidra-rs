
double FUN_14000d260(double *param_1)

{
  double dVar1;
  
  dVar1 = param_1[1];
  if (((ulonglong)dVar1 & 0x24) == 0) {
    if (((ulonglong)dVar1 & 8) == 0) {
      if ((((ulonglong)dVar1 & 0x12) == 0) || (param_1[2] == 0.0)) {
        dVar1 = 0.0;
      }
      else {
        dVar1 = (double)FUN_140034180((longlong)param_1);
      }
    }
    else {
      dVar1 = (double)FUN_140034140(*param_1);
    }
  }
  else {
    dVar1 = *param_1;
  }
  return dVar1;
}

