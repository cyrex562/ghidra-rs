
long printfTempBuf(long *param_1,ulong param_2)

{
  long lVar1;
  
  if (*(char *)((long)param_1 + 0x1c) != '\0') {
    return 0;
  }
  if ((*(uint *)(param_1 + 2) < param_2) && (*(uint *)((long)param_1 + 0x14) < param_2)) {
    *(undefined1 *)((long)param_1 + 0x1c) = 0x12;
    if (*(uint *)((long)param_1 + 0x14) != 0) {
      sqlite3_str_reset();
    }
    if ((*param_1 != 0) && (lVar1 = *(long *)(*param_1 + 0x158), lVar1 != 0)) {
      *(undefined4 *)(lVar1 + 0x18) = 0x12;
      *(int *)(lVar1 + 0x30) = *(int *)(lVar1 + 0x30) + 1;
      return 0;
    }
  }
  else {
    if (*param_1 == 0) {
      lVar1 = sqlite3Malloc(param_2);
    }
    else {
      lVar1 = sqlite3DbMallocRawNN();
    }
    if (lVar1 != 0) {
      return lVar1;
    }
    *(undefined1 *)((long)param_1 + 0x1c) = 7;
    if (*(int *)((long)param_1 + 0x14) != 0) {
      sqlite3_str_reset(param_1);
    }
  }
  return 0;
}

