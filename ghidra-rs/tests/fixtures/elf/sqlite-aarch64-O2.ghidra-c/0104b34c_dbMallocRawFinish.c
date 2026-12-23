
void dbMallocRawFinish(long param_1,undefined8 param_2)

{
  long lVar1;
  
  lVar1 = sqlite3Malloc(param_2);
  if (((lVar1 == 0) && (*(char *)(param_1 + 99) == '\0')) && (*(char *)(param_1 + 100) == '\0')) {
    *(undefined1 *)(param_1 + 99) = 1;
    if (0 < *(int *)(param_1 + 0xdc)) {
      *(undefined4 *)(param_1 + 400) = 1;
    }
    *(undefined2 *)(param_1 + 0x19c) = 0;
    *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
    if (*(long *)(param_1 + 0x158) != 0) {
      *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
    }
  }
  return;
}

