
void FUN_14000e190(undefined8 *param_1)

{
  longlong lVar1;
  longlong *plVar2;
  
  plVar2 = (longlong *)*param_1;
  if ((*(byte *)((longlong)plVar2 + 9) & 0x24) == 0) {
    *(undefined2 *)(plVar2 + 1) = 1;
  }
  else {
    FUN_140032c20(plVar2);
    plVar2 = (longlong *)*param_1;
  }
  *(undefined4 *)((longlong)param_1 + 0x24) = 7;
  lVar1 = plVar2[5];
  if ((*(char *)(lVar1 + 99) == '\0') && (*(char *)(lVar1 + 100) == '\0')) {
    *(undefined1 *)(lVar1 + 99) = 1;
    if (0 < *(int *)(lVar1 + 0xe4)) {
      *(undefined4 *)(lVar1 + 0x198) = 1;
    }
    *(int *)(lVar1 + 0x1a0) = *(int *)(lVar1 + 0x1a0) + 1;
    *(undefined2 *)(lVar1 + 0x1a4) = 0;
    if (*(longlong *)(lVar1 + 0x160) != 0) {
      *(undefined4 *)(*(longlong *)(lVar1 + 0x160) + 0x18) = 7;
    }
  }
  return;
}

