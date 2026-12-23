
int FUN_14000d1f0(ulonglong *param_1)

{
  ulonglong uVar1;
  int iVar2;
  
  uVar1 = param_1[1];
  if (((uVar1 & 2) == 0) || (*(char *)((longlong)param_1 + 10) != '\x02')) {
    if ((uVar1 & 0x10) == 0) {
      iVar2 = 0;
      if ((uVar1 & 1) == 0) {
        iVar2 = FUN_1400330e0(param_1,2);
        return iVar2;
      }
    }
    else {
      iVar2 = *(int *)((longlong)param_1 + 0xc);
      if ((uVar1 & 0x4000) != 0) {
        return iVar2 + (int)*param_1;
      }
    }
  }
  else {
    iVar2 = *(int *)((longlong)param_1 + 0xc);
  }
  return iVar2;
}

