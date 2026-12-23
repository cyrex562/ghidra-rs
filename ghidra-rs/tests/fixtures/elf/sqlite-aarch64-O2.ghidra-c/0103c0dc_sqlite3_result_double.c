
void sqlite3_result_double(double param_1,long *param_2)

{
  double *pdVar1;
  
  pdVar1 = (double *)*param_2;
  if (((ulong)pdVar1[1] & 0x2400) == 0) {
    *(undefined2 *)(pdVar1 + 1) = 1;
  }
  else {
    vdbeMemClearExternAndSetNull(pdVar1);
  }
  if (!NAN(param_1)) {
    *pdVar1 = param_1;
    *(undefined2 *)(pdVar1 + 1) = 8;
  }
  return;
}

