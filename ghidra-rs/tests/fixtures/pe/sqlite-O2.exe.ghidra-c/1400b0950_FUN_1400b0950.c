
undefined8 FUN_1400b0950(longlong *param_1,longlong param_2,int param_3)

{
  longlong *plVar1;
  longlong lVar2;
  undefined8 uVar3;
  longlong *plVar4;
  
  if (*(char *)(param_2 + 0x3f) == '\x01') {
    plVar4 = (longlong *)(param_2 + 0x50);
    do {
      plVar1 = (longlong *)*plVar4;
      plVar4 = plVar1 + 5;
    } while (*plVar1 != *param_1);
    if (*(longlong *)(*(longlong *)plVar1[1] + 0x68) == 0) goto LAB_1400b0a13;
LAB_1400b0a25:
    uVar3 = 0;
  }
  else {
    if ((*(uint *)(param_2 + 0x30) & 0x1001) == 0) {
LAB_1400b09f9:
      if (*(char *)(param_2 + 0x3f) != '\x02' || param_3 != 0) goto LAB_1400b0a25;
    }
    else {
      lVar2 = *param_1;
      if ((*(uint *)(param_2 + 0x30) & 1) == 0) {
        if ((((*(ulonglong *)(lVar2 + 0x30) & 0x10000000) == 0) ||
            ((*(longlong *)(lVar2 + 0x238) != 0 || (*(int *)(lVar2 + 0xe4) != 0)))) ||
           ((0 < *(int *)(lVar2 + 0x21c) && (*(longlong *)(lVar2 + 0x240) == 0))))
        goto LAB_1400b09f9;
      }
      else if ((((uint)*(ulonglong *)(lVar2 + 0x30) & 0x10000001) == 1) ||
              (*(char *)((longlong)param_1 + 0x1e) != '\0')) goto LAB_1400b09f9;
    }
LAB_1400b0a13:
    FUN_1400117e0(param_1);
    uVar3 = 1;
  }
  return uVar3;
}

