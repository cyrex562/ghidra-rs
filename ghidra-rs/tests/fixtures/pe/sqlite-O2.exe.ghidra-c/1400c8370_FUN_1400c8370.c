
void FUN_1400c8370(undefined8 *param_1)

{
  byte bVar1;
  bool bVar2;
  longlong lVar3;
  longlong *plVar4;
  undefined8 *puVar5;
  int iVar6;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    lVar3 = FUN_14000e330((longlong)param_1,0);
  }
  else {
    lVar3 = *(longlong *)(param_1[2] + 0x10);
  }
  if (lVar3 == 0) {
    return;
  }
  if (*(char *)(lVar3 + 0x1c) != '\a') {
    if (*(char *)(lVar3 + 0x1c) != '\x12') {
      if ((ulonglong)*(uint *)(lVar3 + 0x18) == 0) {
        iVar6 = 0;
        puVar5 = (undefined8 *)0x0;
      }
      else {
        *(undefined1 *)(*(longlong *)(lVar3 + 8) + (ulonglong)*(uint *)(lVar3 + 0x18)) = 0;
        puVar5 = *(undefined8 **)(lVar3 + 8);
        iVar6 = *(int *)(lVar3 + 0x18);
      }
      FUN_14000d700(param_1,puVar5,iVar6,'\x01',(undefined *)0xffffffffffffffff);
      return;
    }
    *(undefined4 *)((longlong)param_1 + 0x24) = 0x12;
    plVar4 = (longlong *)*param_1;
    if (plVar4[5] == 0) {
      bVar2 = false;
      bVar1 = *(byte *)((longlong)plVar4 + 9);
    }
    else {
      bVar2 = *(int *)(plVar4[5] + 0x88) < 0x16;
      bVar1 = *(byte *)((longlong)plVar4 + 9);
    }
    if (((bVar1 & 0x24) != 0) || ((int)plVar4[4] != 0)) {
      FUN_140032b50(plVar4);
    }
    plVar4[2] = (longlong)"string or blob too big";
    plVar4[6] = 0;
    *(undefined4 *)((longlong)plVar4 + 0xc) = 0x16;
    *(undefined2 *)(plVar4 + 1) = 0xa02;
    *(undefined1 *)((longlong)plVar4 + 10) = 1;
    if (((bVar2) && (plVar4[5] != 0)) && (lVar3 = *(longlong *)(plVar4[5] + 0x160), lVar3 != 0)) {
      *(undefined4 *)(lVar3 + 0x18) = 0x12;
      *(int *)(lVar3 + 0x30) = *(int *)(lVar3 + 0x30) + 1;
    }
    return;
  }
  plVar4 = (longlong *)*param_1;
  if ((*(byte *)((longlong)plVar4 + 9) & 0x24) == 0) {
    *(undefined2 *)(plVar4 + 1) = 1;
  }
  else {
    FUN_140032c20(plVar4);
    plVar4 = (longlong *)*param_1;
  }
  *(undefined4 *)((longlong)param_1 + 0x24) = 7;
  lVar3 = plVar4[5];
  if (*(char *)(lVar3 + 99) != '\0') {
    return;
  }
  if (*(char *)(lVar3 + 100) != '\0') {
    return;
  }
  *(undefined1 *)(lVar3 + 99) = 1;
  if (0 < *(int *)(lVar3 + 0xe4)) {
    *(undefined4 *)(lVar3 + 0x198) = 1;
  }
  *(int *)(lVar3 + 0x1a0) = *(int *)(lVar3 + 0x1a0) + 1;
  *(undefined2 *)(lVar3 + 0x1a4) = 0;
  if (*(longlong *)(lVar3 + 0x160) == 0) {
    return;
  }
  *(undefined4 *)(*(longlong *)(lVar3 + 0x160) + 0x18) = 7;
  return;
}

