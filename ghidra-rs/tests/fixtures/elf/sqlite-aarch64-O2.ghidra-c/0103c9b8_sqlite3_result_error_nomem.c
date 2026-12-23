
void sqlite3_result_error_nomem(long *param_1)

{
  long lVar1;
  
  lVar1 = *param_1;
  if ((*(ushort *)(lVar1 + 8) & 0x2400) == 0) {
    *(undefined2 *)(lVar1 + 8) = 1;
  }
  else {
    vdbeMemClearExternAndSetNull();
    lVar1 = *param_1;
  }
  lVar1 = *(long *)(lVar1 + 0x28);
  *(undefined4 *)((long)param_1 + 0x24) = 7;
  if ((*(char *)(lVar1 + 99) == '\0') && (*(char *)(lVar1 + 100) == '\0')) {
    *(undefined1 *)(lVar1 + 99) = 1;
    if (0 < *(int *)(lVar1 + 0xdc)) {
      *(undefined4 *)(lVar1 + 400) = 1;
    }
    *(undefined2 *)(lVar1 + 0x19c) = 0;
    *(int *)(lVar1 + 0x198) = *(int *)(lVar1 + 0x198) + 1;
    if (*(long *)(lVar1 + 0x158) != 0) {
      *(undefined4 *)(*(long *)(lVar1 + 0x158) + 0x18) = 7;
    }
  }
  return;
}

