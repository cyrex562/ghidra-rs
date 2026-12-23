
longlong FUN_1400c8710(undefined8 *param_1,longlong param_2)

{
  int iVar1;
  longlong lVar2;
  longlong *plVar3;
  
  plVar3 = (longlong *)*param_1;
  lVar2 = plVar3[5];
  if (*(int *)(lVar2 + 0x88) < param_2) {
    *(undefined4 *)((longlong)param_1 + 0x24) = 0x12;
    iVar1 = *(int *)(lVar2 + 0x88);
    if (((*(byte *)((longlong)plVar3 + 9) & 0x24) != 0) || ((int)plVar3[4] != 0)) {
      FUN_140032b50(plVar3);
    }
    plVar3[2] = (longlong)"string or blob too big";
    plVar3[6] = 0;
    *(undefined4 *)((longlong)plVar3 + 0xc) = 0x16;
    *(undefined2 *)(plVar3 + 1) = 0xa02;
    *(undefined1 *)((longlong)plVar3 + 10) = 1;
    if (((iVar1 < 0x16) && (plVar3[5] != 0)) &&
       (lVar2 = *(longlong *)(plVar3[5] + 0x160), lVar2 != 0)) {
      *(undefined4 *)(lVar2 + 0x18) = 0x12;
      *(int *)(lVar2 + 0x30) = *(int *)(lVar2 + 0x30) + 1;
    }
  }
  else {
    lVar2 = FUN_140002c10(param_2);
    if (lVar2 != 0) {
      return lVar2;
    }
    plVar3 = (longlong *)*param_1;
    if ((*(byte *)((longlong)plVar3 + 9) & 0x24) == 0) {
      *(undefined2 *)(plVar3 + 1) = 1;
    }
    else {
      FUN_140032c20(plVar3);
      plVar3 = (longlong *)*param_1;
    }
    *(undefined4 *)((longlong)param_1 + 0x24) = 7;
    lVar2 = plVar3[5];
    if ((*(char *)(lVar2 + 99) == '\0') && (*(char *)(lVar2 + 100) == '\0')) {
      *(undefined1 *)(lVar2 + 99) = 1;
      if (0 < *(int *)(lVar2 + 0xe4)) {
        *(undefined4 *)(lVar2 + 0x198) = 1;
      }
      *(int *)(lVar2 + 0x1a0) = *(int *)(lVar2 + 0x1a0) + 1;
      *(undefined2 *)(lVar2 + 0x1a4) = 0;
      if (*(longlong *)(lVar2 + 0x160) != 0) {
        *(undefined4 *)(*(longlong *)(lVar2 + 0x160) + 0x18) = 7;
      }
    }
  }
  return 0;
}

