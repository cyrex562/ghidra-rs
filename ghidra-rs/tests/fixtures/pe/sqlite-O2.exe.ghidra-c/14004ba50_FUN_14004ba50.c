
void FUN_14004ba50(undefined8 *param_1,undefined4 param_2,undefined2 param_3)

{
  longlong *plVar1;
  longlong lVar2;
  longlong lVar3;
  
  *(undefined2 *)((longlong)param_1 + 0x34) = param_3;
  (*DAT_14011cb18)(*(undefined8 *)(param_1[3] + 0x40),*param_1,*(undefined4 *)(param_1 + 6),param_2)
  ;
  *(undefined4 *)(param_1 + 6) = param_2;
  if ((~*(uint *)((longlong)param_1 + 0x34) & 10) != 0) {
    return;
  }
  plVar1 = (longlong *)param_1[3];
  lVar2 = param_1[8];
  if ((undefined8 *)plVar1[2] == param_1) {
    plVar1[2] = lVar2;
  }
  lVar3 = param_1[7];
  if (lVar3 == 0) {
    plVar1[1] = lVar2;
    if (lVar2 != 0) goto LAB_14004bac1;
    *(undefined1 *)((longlong)plVar1 + 0x2d) = 2;
    param_1[7] = 0;
    param_1[8] = 0;
LAB_14004baed:
    plVar1[1] = (longlong)param_1;
    if (*(char *)((longlong)plVar1 + 0x2c) != '\0') {
      *(undefined1 *)((longlong)plVar1 + 0x2d) = 1;
    }
  }
  else {
    *(longlong *)(lVar3 + 0x40) = lVar2;
    if (lVar2 == 0) {
      param_1[8] = 0;
    }
    else {
LAB_14004bac1:
      *(longlong *)(lVar2 + 0x38) = lVar3;
      lVar3 = *plVar1;
      param_1[8] = 0;
      param_1[7] = lVar3;
      if (lVar3 == 0) goto LAB_14004baed;
    }
    *(undefined8 **)(lVar3 + 0x40) = param_1;
  }
  *plVar1 = (longlong)param_1;
  return;
}

