
uint apiHandleError(long param_1,uint param_2)

{
  int iVar1;
  undefined2 uVar2;
  
  if ((param_2 == 0xc0a) || (*(char *)(param_1 + 99) != '\0')) {
    if ((*(char *)(param_1 + 99) != '\0') && (*(int *)(param_1 + 0xdc) == 0)) {
      *(undefined1 *)(param_1 + 99) = 0;
      *(undefined4 *)(param_1 + 400) = 0;
      iVar1 = *(int *)(param_1 + 0x198) + -1;
      *(int *)(param_1 + 0x198) = iVar1;
      uVar2 = 0;
      if (iVar1 == 0) {
        uVar2 = *(undefined2 *)(param_1 + 0x19e);
      }
      *(undefined2 *)(param_1 + 0x19c) = uVar2;
    }
    param_2 = 7;
    *(undefined4 *)(param_1 + 0x50) = 7;
    sqlite3ErrorFinish(param_1,7);
  }
  else {
    param_2 = *(uint *)(param_1 + 0x54) & param_2;
  }
  return param_2;
}

