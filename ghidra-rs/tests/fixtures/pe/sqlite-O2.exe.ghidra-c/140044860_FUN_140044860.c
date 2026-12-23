
void FUN_140044860(undefined8 *param_1,longlong param_2)

{
  longlong lVar1;
  longlong *plVar2;
  undefined8 *puVar3;
  longlong *plVar4;
  
  if (*(short *)(param_1 + 6) != 0) {
    plVar4 = (longlong *)param_1[4];
    *(short *)(param_1 + 6) = *(short *)(param_1 + 6) + -1;
    param_1[4] = plVar4 + 3;
    if (plVar4 == (longlong *)0x0) {
      return;
    }
    goto LAB_140044948;
  }
  lVar1 = param_1[1];
  if (*(ushort *)(lVar1 + 0x1a4) < 0x3f8) {
    if (*(int *)(lVar1 + 0x1a0) == 0) {
      *(int *)(lVar1 + 0x1b4) = *(int *)(lVar1 + 0x1b4) + 1;
    }
    else if (*(char *)(lVar1 + 99) != '\0') {
      return;
    }
LAB_14004490f:
    puVar3 = (undefined8 *)FUN_14001d200(lVar1,0x3f8);
    if (puVar3 == (undefined8 *)0x0) {
      return;
    }
  }
  else {
    puVar3 = *(undefined8 **)(lVar1 + 0x1c8);
    if (puVar3 == (undefined8 *)0x0) {
      puVar3 = *(undefined8 **)(lVar1 + 0x1c0);
      if (puVar3 == (undefined8 *)0x0) {
        *(int *)(lVar1 + 0x1b8) = *(int *)(lVar1 + 0x1b8) + 1;
        goto LAB_14004490f;
      }
      *(undefined8 *)(lVar1 + 0x1c0) = *puVar3;
      *(int *)(lVar1 + 0x1b0) = *(int *)(lVar1 + 0x1b0) + 1;
    }
    else {
      *(undefined8 *)(lVar1 + 0x1c8) = *puVar3;
      *(int *)(lVar1 + 0x1b0) = *(int *)(lVar1 + 0x1b0) + 1;
    }
  }
  *puVar3 = *param_1;
  *param_1 = puVar3;
  plVar4 = puVar3 + 1;
  *(undefined2 *)(param_1 + 6) = 0x29;
  param_1[4] = puVar3 + 4;
LAB_140044948:
  *plVar4 = param_2;
  plVar4[1] = 0;
  plVar2 = (longlong *)param_1[3];
  if (plVar2 == (longlong *)0x0) {
    param_1[2] = plVar4;
  }
  else {
    if (param_2 <= *plVar2) {
      *(byte *)((longlong)param_1 + 0x32) = *(byte *)((longlong)param_1 + 0x32) & 0xfe;
    }
    plVar2[1] = (longlong)plVar4;
  }
  param_1[3] = plVar4;
  return;
}

