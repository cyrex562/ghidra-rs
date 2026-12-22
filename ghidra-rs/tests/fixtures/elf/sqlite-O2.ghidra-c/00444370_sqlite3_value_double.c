
double sqlite3_value_double(double *param_1)

{
  double dVar1;
  
  dVar1 = param_1[1];
  if (((ulong)dVar1 & 8) != 0) {
    return *param_1;
  }
  if (((ulong)dVar1 & 0x24) != 0) {
    return (double)(long)*param_1;
  }
  if (((ulong)dVar1 & 0x12) == 0) {
    return 0.0;
  }
  dVar1 = (double)memRealValue_isra_0(*(undefined1 *)((long)param_1 + 10),
                                      *(undefined4 *)((long)param_1 + 0xc),param_1[2]);
  return dVar1;
}

