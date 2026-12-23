
uint sqlite3VdbeBooleanValue(double *param_1,uint param_2)

{
  ushort uVar1;
  bool bVar2;
  double dVar3;
  
  uVar1 = *(ushort *)(param_1 + 1);
  if ((uVar1 & 0x24) == 0) {
    if ((uVar1 & 1) != 0) {
      return param_2;
    }
    if ((uVar1 >> 3 & 1) == 0) {
      if ((uVar1 & 0x12) == 0) {
        dVar3 = 0.0;
      }
      else {
        dVar3 = (double)memRealValue();
      }
    }
    else {
      dVar3 = *param_1;
    }
    bVar2 = false;
    if (!NAN(dVar3)) {
      bVar2 = dVar3 == 0.0;
    }
  }
  else {
    bVar2 = *param_1 == 0.0;
  }
  return (uint)!bVar2;
}

