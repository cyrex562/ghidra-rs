
undefined8
pageInsertArray(long param_1,long param_2,undefined8 *param_3,ushort *param_4,int param_5,
               int param_6,long param_7)

{
  uint uVar1;
  ____u8 dest;
  ____u8 src;
  long lVar2;
  ____u8 puVar3;
  ulong len;
  long lVar4;
  ____u8 puVar5;
  long lVar6;
  undefined1 auStack_64 [4];
  
  if (param_6 < 1) {
    return 0;
  }
  lVar6 = *(long *)(param_1 + 0x50);
  puVar5 = (____u8)*param_3;
  if (param_5 < *(int *)(param_7 + 0x50)) {
    lVar4 = 0;
  }
  else if (param_5 < *(int *)(param_7 + 0x54)) {
    lVar4 = 1;
  }
  else if (param_5 < *(int *)(param_7 + 0x58)) {
    lVar4 = 2;
  }
  else if (param_5 < *(int *)(param_7 + 0x5c)) {
    lVar4 = 3;
  }
  else if (param_5 < *(int *)(param_7 + 0x60)) {
    lVar4 = 4;
  }
  else {
    lVar4 = 5;
    if (*(int *)(param_7 + 100) <= param_5) {
      lVar4 = 6;
    }
  }
  lVar2 = (long)param_5;
  puVar3 = *(____u8 *)(param_7 + 0x20 + lVar4 * 8);
  while( true ) {
    len = (ulong)*(ushort *)(*(long *)(param_7 + 0x18) + lVar2 * 2);
    if (((*(char *)(lVar6 + 1) == '\0') && (*(char *)(lVar6 + 2) == '\0')) ||
       (dest = (____u8)pageFindSlot(param_1,len,auStack_64), dest == (____u8)0x0)) {
      if ((long)puVar5 - param_2 < (long)len) {
        return 1;
      }
      dest = puVar5 + -len;
      puVar5 = dest;
    }
    else {
    }
    src = *(____u8 *)(*(long *)(param_7 + 0x10) + lVar2 * 8);
    if ((src < puVar3) && (puVar3 < src + len)) break;
    memmoveFast(dest,src,len);
    uVar1 = (int)dest - (int)lVar6;
    *param_4 = (ushort)(uVar1 >> 8) & 0xff | (ushort)((uVar1 & 0xff00ff) << 8);
    if ((long)(param_6 + param_5) <= lVar2 + 1) {
      *param_3 = puVar5;
      return 0;
    }
    if ((long)((int *)(param_7 + 0x50))[(int)lVar4] <= lVar2 + 1) {
      lVar4 = (long)(int)lVar4 + 1;
      puVar3 = *(____u8 *)(param_7 + 0x20 + lVar4 * 8);
    }
    param_4 = param_4 + 1;
    lVar2 = lVar2 + 1;
  }
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11c5a,&DAT_01004379);
  return 1;
}

