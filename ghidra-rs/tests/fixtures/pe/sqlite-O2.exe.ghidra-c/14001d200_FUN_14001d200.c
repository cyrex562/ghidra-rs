
void FUN_14001d200(longlong param_1,longlong param_2)

{
  longlong lVar1;
  
  lVar1 = FUN_140002c10(param_2);
  if (((lVar1 == 0) && (*(char *)(param_1 + 99) == '\0')) && (*(char *)(param_1 + 100) == '\0')) {
    *(undefined1 *)(param_1 + 99) = 1;
    if (0 < *(int *)(param_1 + 0xe4)) {
      *(undefined4 *)(param_1 + 0x198) = 1;
    }
    *(int *)(param_1 + 0x1a0) = *(int *)(param_1 + 0x1a0) + 1;
    *(undefined2 *)(param_1 + 0x1a4) = 0;
    if (*(longlong *)(param_1 + 0x160) != 0) {
      *(undefined4 *)(*(longlong *)(param_1 + 0x160) + 0x18) = 7;
    }
  }
  return;
}

