
undefined8 querySharedCacheTableLock(long param_1,int param_2,char param_3)

{
  long lVar1;
  long *plVar2;
  
  if (*(char *)(param_1 + 0x11) == '\0') {
    return 0;
  }
  lVar1 = *(long *)(param_1 + 8);
  if ((*(long *)(lVar1 + 0x80) == param_1) || ((*(byte *)(lVar1 + 0x28) & 0x40) == 0)) {
    plVar2 = *(long **)(lVar1 + 0x78);
    if (plVar2 == (long *)0x0) {
      return 0;
    }
    while (((*plVar2 == param_1 || ((int)plVar2[1] != param_2)) ||
           (*(char *)((long)plVar2 + 0xc) == param_3))) {
      plVar2 = (long *)plVar2[2];
      if (plVar2 == (long *)0x0) {
        return 0;
      }
    }
    if (param_3 == '\x02') {
      *(ushort *)(lVar1 + 0x28) = *(ushort *)(lVar1 + 0x28) | 0x80;
    }
  }
  return 0x106;
}

