
int FUN_14002b6a0(longlong *param_1,undefined4 *param_2)

{
  longlong *plVar1;
  int iVar2;
  
  if (((char)param_1[2] == '\0') && (param_1[0x24] == 0)) {
    if (*(char *)((longlong)param_1 + 0x11) != '\0') {
      return 0xe;
    }
    if ((char)param_1[1] == '\0') {
      if (**(int **)param_1[9] < 2) {
        return 0xe;
      }
      if (*(longlong *)(*(int **)param_1[9] + 0x1a) == 0) {
        return 0xe;
      }
    }
    plVar1 = (longlong *)param_1[10];
    if (*plVar1 != 0) {
      (**(code **)(*plVar1 + 8))(plVar1);
      *plVar1 = 0;
    }
    iVar2 = FUN_14002ba00(param_1);
    if (iVar2 != 0) {
      return iVar2;
    }
    *(undefined1 *)((longlong)param_1 + 9) = 5;
    *(undefined1 *)((longlong)param_1 + 0x15) = 0;
  }
  else {
    *param_2 = 1;
  }
  return 0;
}

