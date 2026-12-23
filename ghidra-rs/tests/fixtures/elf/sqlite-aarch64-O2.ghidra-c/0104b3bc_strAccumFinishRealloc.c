
____u8 strAccumFinishRealloc(long *param_1)

{
  ____u8 dest;
  
  if (*param_1 == 0) {
    dest = (____u8)sqlite3Malloc((int)param_1[3] + 1);
  }
  else {
    dest = (____u8)sqlite3DbMallocRawNN();
  }
  if (dest == (____u8)0x0) {
    *(undefined1 *)((long)param_1 + 0x1c) = 7;
    if (*(int *)((long)param_1 + 0x14) != 0) {
      sqlite3_str_reset(param_1);
    }
  }
  else {
    memcpyFast(dest,(____const_u8)param_1[1],(ulong)((int)param_1[3] + 1));
    *(byte *)((long)param_1 + 0x1d) = *(byte *)((long)param_1 + 0x1d) | 4;
  }
  param_1[1] = (long)dest;
  return dest;
}

