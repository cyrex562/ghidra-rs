
long printfTempBuf(long *param_1,long param_2)

{
  byte bVar1;
  long lVar2;
  
  if (*(char *)((long)param_1 + 0x1c) != '\0') {
    return 0;
  }
  lVar2 = *param_1;
  if (((long)(ulong)*(uint *)(param_1 + 2) < param_2) &&
     ((long)(ulong)*(uint *)((long)param_1 + 0x14) < param_2)) {
    *(undefined1 *)((long)param_1 + 0x1c) = 0x12;
    if (*(uint *)((long)param_1 + 0x14) != 0) {
      bVar1 = *(byte *)((long)param_1 + 0x1d);
      if ((bVar1 & 4) != 0) {
        if (param_1[1] != 0) {
          sqlite3DbFreeNN();
          bVar1 = *(byte *)((long)param_1 + 0x1d);
          lVar2 = *param_1;
        }
        *(byte *)((long)param_1 + 0x1d) = bVar1 & 0xfb;
      }
      *(undefined4 *)(param_1 + 2) = 0;
      *(undefined4 *)(param_1 + 3) = 0;
      param_1[1] = 0;
    }
    if ((lVar2 != 0) && (lVar2 = *(long *)(lVar2 + 0x158), lVar2 != 0)) {
      *(int *)(lVar2 + 0x30) = *(int *)(lVar2 + 0x30) + 1;
      *(undefined4 *)(lVar2 + 0x18) = 0x12;
    }
  }
  else {
    if (lVar2 == 0) {
      lVar2 = sqlite3Malloc(param_2);
    }
    else {
      lVar2 = sqlite3DbMallocRawNN();
    }
    if (lVar2 != 0) {
      return lVar2;
    }
    *(undefined1 *)((long)param_1 + 0x1c) = 7;
    if (*(int *)((long)param_1 + 0x14) != 0) {
      bVar1 = *(byte *)((long)param_1 + 0x1d);
      if ((bVar1 & 4) != 0) {
        if (param_1[1] != 0) {
          sqlite3DbFreeNN(*param_1);
          bVar1 = *(byte *)((long)param_1 + 0x1d);
        }
        *(byte *)((long)param_1 + 0x1d) = bVar1 & 0xfb;
      }
      *(undefined4 *)(param_1 + 2) = 0;
      *(undefined4 *)(param_1 + 3) = 0;
      param_1[1] = 0;
    }
  }
  return 0;
}

