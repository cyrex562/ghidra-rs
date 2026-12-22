
undefined4 sqlite3_limit(long param_1,uint param_2,int param_3)

{
  long lVar1;
  int iVar2;
  undefined4 uVar3;
  
  if (param_2 < 0xc) {
    lVar1 = (long)(int)param_2 + 0x20;
    uVar3 = *(undefined4 *)(param_1 + 8 + lVar1 * 4);
    if (-1 < param_3) {
      iVar2 = *(int *)(aHardLimit + (long)(int)param_2 * 4);
      if (param_3 < *(int *)(aHardLimit + (long)(int)param_2 * 4)) {
        iVar2 = param_3;
      }
      *(int *)(param_1 + 8 + lVar1 * 4) = iVar2;
    }
  }
  else {
    uVar3 = 0xffffffff;
  }
  return uVar3;
}

