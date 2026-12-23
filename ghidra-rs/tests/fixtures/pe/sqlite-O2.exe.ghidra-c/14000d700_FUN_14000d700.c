
void FUN_14000d700(undefined8 *param_1,undefined8 *param_2,int param_3,char param_4,
                  undefined *param_5)

{
  byte bVar1;
  longlong lVar2;
  bool bVar3;
  undefined8 uVar4;
  longlong *plVar5;
  
  uVar4 = FUN_14000d980((longlong *)*param_1,param_2,(longlong)param_3,param_4,param_5);
  if ((int)uVar4 == 0) {
    return;
  }
  if ((int)uVar4 == 0x12) {
    *(undefined4 *)((longlong)param_1 + 0x24) = 0x12;
    plVar5 = (longlong *)*param_1;
    if (plVar5[5] == 0) {
      bVar3 = false;
      bVar1 = *(byte *)((longlong)plVar5 + 9);
    }
    else {
      bVar3 = *(int *)(plVar5[5] + 0x88) < 0x16;
      bVar1 = *(byte *)((longlong)plVar5 + 9);
    }
    if (((bVar1 & 0x24) != 0) || ((int)plVar5[4] != 0)) {
      FUN_140032b50(plVar5);
    }
    plVar5[2] = (longlong)"string or blob too big";
    plVar5[6] = 0;
    *(undefined4 *)((longlong)plVar5 + 0xc) = 0x16;
    *(undefined2 *)(plVar5 + 1) = 0xa02;
    *(undefined1 *)((longlong)plVar5 + 10) = 1;
    if (((bVar3) && (plVar5[5] != 0)) && (lVar2 = *(longlong *)(plVar5[5] + 0x160), lVar2 != 0)) {
      *(undefined4 *)(lVar2 + 0x18) = 0x12;
      *(int *)(lVar2 + 0x30) = *(int *)(lVar2 + 0x30) + 1;
    }
    return;
  }
  plVar5 = (longlong *)*param_1;
  if ((*(byte *)((longlong)plVar5 + 9) & 0x24) == 0) {
    *(undefined2 *)(plVar5 + 1) = 1;
  }
  else {
    FUN_140032c20(plVar5);
    plVar5 = (longlong *)*param_1;
  }
  *(undefined4 *)((longlong)param_1 + 0x24) = 7;
  lVar2 = plVar5[5];
  if (*(char *)(lVar2 + 99) != '\0') {
    return;
  }
  if (*(char *)(lVar2 + 100) != '\0') {
    return;
  }
  *(undefined1 *)(lVar2 + 99) = 1;
  if (0 < *(int *)(lVar2 + 0xe4)) {
    *(undefined4 *)(lVar2 + 0x198) = 1;
  }
  *(int *)(lVar2 + 0x1a0) = *(int *)(lVar2 + 0x1a0) + 1;
  *(undefined2 *)(lVar2 + 0x1a4) = 0;
  if (*(longlong *)(lVar2 + 0x160) == 0) {
    return;
  }
  *(undefined4 *)(*(longlong *)(lVar2 + 0x160) + 0x18) = 7;
  return;
}

