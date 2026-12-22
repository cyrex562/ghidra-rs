
void * strAccumFinishRealloc(long *param_1)

{
  byte bVar1;
  void *__dest;
  
  if (*param_1 == 0) {
    __dest = (void *)sqlite3Malloc((int)param_1[3] + 1);
  }
  else {
    __dest = (void *)sqlite3DbMallocRawNN();
  }
  if (__dest == (void *)0x0) {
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
    }
  }
  else {
    memcpy(__dest,(void *)param_1[1],(ulong)((int)param_1[3] + 1));
    *(byte *)((long)param_1 + 0x1d) = *(byte *)((long)param_1 + 0x1d) | 4;
  }
  param_1[1] = (long)__dest;
  return __dest;
}

