
uint FUN_140051f90(double *param_1,double *param_2,undefined8 param_3,undefined8 param_4)

{
  uint uVar1;
  int iVar2;
  double *pdVar3;
  undefined8 local_res20;
  
  local_res20 = param_4;
  pdVar3 = (double *)FUN_140020970(param_1,param_3,&local_res20,param_4,&local_res20);
  if (pdVar3 == (double *)0x0) {
    return 7;
  }
  uVar1 = FUN_140052130(param_1,param_2,pdVar3);
  if (param_1 != (double *)0x0) {
    if (param_1[0x60] != 0.0) {
      FUN_14001cf80((longlong)param_1,(ulonglong)pdVar3);
      return uVar1;
    }
    if (pdVar3 < (double *)param_1[0x3e]) {
      if ((double *)param_1[0x3c] <= pdVar3) {
        *pdVar3 = param_1[0x3b];
        param_1[0x3b] = (double)pdVar3;
        return uVar1;
      }
      if ((double *)param_1[0x3d] <= pdVar3) {
        *pdVar3 = param_1[0x39];
        param_1[0x39] = (double)pdVar3;
        return uVar1;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(pdVar3);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pdVar3);
  return uVar1;
}

