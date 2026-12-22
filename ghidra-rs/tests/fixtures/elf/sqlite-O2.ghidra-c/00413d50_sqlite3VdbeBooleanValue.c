
uint sqlite3VdbeBooleanValue(double *param_1,uint param_2)

{
  uint uVar1;
  double dVar2;
  
  dVar2 = param_1[1];
  if (((ulong)dVar2 & 0x24) != 0) {
    return (uint)(*param_1 != 0.0);
  }
  if (((ulong)dVar2 & 1) == 0) {
    if (((ulong)dVar2 & 8) != 0) {
      uVar1 = (uint)NAN(*param_1);
      if (*param_1 != 0.0) {
        uVar1 = 1;
      }
      return uVar1;
    }
    param_2 = 0;
    if (((ulong)dVar2 & 0x12) != 0) {
      dVar2 = (double)memRealValue_isra_0(*(undefined1 *)((long)param_1 + 10),
                                          *(undefined4 *)((long)param_1 + 0xc),param_1[2]);
      uVar1 = (uint)NAN(dVar2);
      if (dVar2 != 0.0) {
        uVar1 = 1;
      }
      return uVar1;
    }
  }
  return param_2;
}

