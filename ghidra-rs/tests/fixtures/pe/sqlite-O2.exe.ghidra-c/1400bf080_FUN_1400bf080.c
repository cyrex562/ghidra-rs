
undefined8 FUN_1400bf080(longlong *param_1,int param_2,longlong param_3)

{
  longlong lVar1;
  longlong *plVar2;
  char *pcVar3;
  ulonglong uVar4;
  longlong *plVar5;
  
  plVar2 = (longlong *)param_1[2];
  if (plVar2 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar2 = FUN_1400119b0(param_1);
  }
  if ((*(char *)(param_3 + 0x3f) == '\x01') &&
     (plVar5 = *(longlong **)(param_3 + 0x50), plVar5 != (longlong *)0x0)) {
    do {
      if (*plVar5 == *param_1) goto LAB_1400bf101;
      plVar5 = (longlong *)plVar5[5];
    } while (plVar5 != (longlong *)0x0);
  }
  plVar5 = (longlong *)0x0;
LAB_1400bf101:
  if (1 < (int)*(uint *)(plVar2 + 0x13)) {
    uVar4 = 1;
    do {
      pcVar3 = &DAT_14011eb68;
      if (*(char *)(*plVar2 + 99) == '\0') {
        pcVar3 = (char *)(uVar4 * 0x18 + plVar2[0x12]);
      }
      if (*pcVar3 == -0x55) {
        if (*(longlong **)(pcVar3 + 0x10) == plVar5) {
          return 1;
        }
      }
      else if ((*pcVar3 == 'd') && (*(int *)(pcVar3 + 0xc) == param_2)) {
        if (*(int *)(pcVar3 + 8) == *(int *)(param_3 + 0x28)) {
          return 1;
        }
        for (lVar1 = *(longlong *)(param_3 + 0x10); lVar1 != 0; lVar1 = *(longlong *)(lVar1 + 0x28))
        {
          if (*(int *)(pcVar3 + 8) == *(int *)(lVar1 + 0x58)) {
            return 1;
          }
        }
      }
      uVar4 = uVar4 + 1;
    } while (uVar4 != *(uint *)(plVar2 + 0x13));
  }
  return 0;
}

