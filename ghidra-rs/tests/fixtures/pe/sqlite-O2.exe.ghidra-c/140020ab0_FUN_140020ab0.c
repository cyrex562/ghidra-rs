
undefined8 FUN_140020ab0(longlong *param_1)

{
  longlong *plVar1;
  int iVar2;
  ulonglong uVar3;
  undefined8 uVar4;
  longlong *local_28;
  
  plVar1 = (longlong *)*param_1;
  if (*(longlong *)(plVar1[4] + 0x28) != 0) {
    return 0;
  }
  if (*(char *)((longlong)param_1 + 0x10b) != '\0') {
    return 0;
  }
  uVar3 = FUN_140020ba0(*plVar1,(char *)0x0,(longlong)plVar1,&local_28,0,0x21e);
  iVar2 = (int)uVar3;
  if (iVar2 == 0) {
    *(longlong **)(plVar1[4] + 0x28) = local_28;
    uVar4 = FUN_14001b730(local_28,*(uint *)(plVar1 + 0xe),0,0);
    if ((int)uVar4 != 7) {
      return 0;
    }
    if (*(char *)((longlong)plVar1 + 99) != '\0') {
      return 1;
    }
    if (*(char *)((longlong)plVar1 + 100) != '\0') {
      return 1;
    }
    *(undefined1 *)((longlong)plVar1 + 99) = 1;
    if (0 < *(int *)((longlong)plVar1 + 0xe4)) {
      *(undefined4 *)(plVar1 + 0x33) = 1;
    }
    *(int *)(plVar1 + 0x34) = (int)plVar1[0x34] + 1;
    *(undefined2 *)((longlong)plVar1 + 0x1a4) = 0;
    param_1 = (longlong *)plVar1[0x2c];
    iVar2 = 7;
    if (param_1 == (longlong *)0x0) {
      return 1;
    }
  }
  else {
    FUN_1400117e0(param_1);
  }
  *(int *)(param_1 + 3) = iVar2;
  return 1;
}

