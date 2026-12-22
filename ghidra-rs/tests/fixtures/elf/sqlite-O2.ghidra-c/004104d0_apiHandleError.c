
uint apiHandleError(long param_1,uint param_2)

{
  int *piVar1;
  undefined2 uVar2;
  
  if (*(char *)(param_1 + 99) == '\0') {
    if (param_2 != 0xc0a) {
      return *(uint *)(param_1 + 0x54) & param_2;
    }
  }
  else if (*(int *)(param_1 + 0xdc) == 0) {
    *(undefined1 *)(param_1 + 99) = 0;
    uVar2 = 0;
    *(undefined4 *)(param_1 + 400) = 0;
    piVar1 = (int *)(param_1 + 0x198);
    *piVar1 = *piVar1 + -1;
    if (*piVar1 == 0) {
      uVar2 = *(undefined2 *)(param_1 + 0x19e);
    }
    *(undefined2 *)(param_1 + 0x19c) = uVar2;
  }
  *(undefined4 *)(param_1 + 0x50) = 7;
  sqlite3ErrorFinish(param_1,7);
  return 7;
}

