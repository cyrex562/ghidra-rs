
void FUN_14002fc30(longlong param_1,undefined4 param_2,longlong *param_3)

{
  int iVar1;
  
  switch(param_2) {
  case 0xffffffef:
  case 0xfffffff1:
  case 0xfffffff2:
  case 0xfffffff3:
  case 0xfffffff9:
    if (param_3 == (longlong *)0x0) {
      return;
    }
    goto LAB_14002fc60;
  case 0xfffffff0:
    FUN_14002fd80(param_1,param_3);
    return;
  case 0xfffffff4:
    if (*(longlong *)(param_1 + 0x300) == 0) {
      FUN_140030100(param_3);
      return;
    }
    break;
  case 0xfffffff5:
    if (*(longlong *)(param_1 + 0x300) == 0) {
      FUN_14000d600(param_3);
      return;
    }
    FUN_14002ffa0(param_1,param_3);
    return;
  case 0xfffffff7:
    if (*(longlong *)(param_1 + 0x300) == 0) {
      FUN_14002fee0((int *)param_3);
      return;
    }
    break;
  case 0xfffffff8:
    if ((*param_3 & 0x1000000000) == 0) {
      return;
    }
LAB_14002fc60:
    if (param_1 != 0) {
      if (*(longlong *)(param_1 + 0x300) != 0) {
        FUN_14001cf80(param_1,(ulonglong)param_3);
        return;
      }
      if (param_3 < *(longlong **)(param_1 + 0x1f0)) {
        if (*(longlong **)(param_1 + 0x1e0) <= param_3) {
          *param_3 = *(longlong *)(param_1 + 0x1d8);
          *(longlong **)(param_1 + 0x1d8) = param_3;
          return;
        }
        if (*(longlong **)(param_1 + 0x1e8) <= param_3) {
          *param_3 = *(longlong *)(param_1 + 0x1c8);
          *(longlong **)(param_1 + 0x1c8) = param_3;
          return;
        }
      }
    }
    if (DAT_14011ca28 != 0) {
      iVar1 = (*DAT_14011ca60)(param_3);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x00014002fd3c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_14011ca50)(param_3);
    return;
  }
  return;
}

