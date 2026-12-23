
void FUN_1400aa330(longlong param_1,int param_2,uint param_3,longlong *param_4)

{
  bool bVar1;
  uint uVar2;
  
  if ((int)param_3 < 1 || param_4 == (longlong *)0x0) {
    return;
  }
  while ((char)*param_4 < 'B') {
    param_2 = param_2 + 1;
    param_4 = (longlong *)((longlong)param_4 + 1);
    uVar2 = param_3 - 1;
    bVar1 = (int)param_3 < 1;
    param_3 = uVar2;
    if (uVar2 == 0 || bVar1) {
      return;
    }
  }
  if (1 < param_3) {
    do {
      if ('A' < *(char *)((longlong)param_4 + ((ulonglong)param_3 - 1))) goto LAB_1400aa390;
      bVar1 = 2 < (int)param_3;
      param_3 = param_3 - 1;
    } while (bVar1);
  }
  param_3 = 1;
LAB_1400aa390:
  FUN_140073cc0(*(longlong **)(param_1 + 0x10),0x5e,param_2,param_3,0,param_4,param_3);
  return;
}

