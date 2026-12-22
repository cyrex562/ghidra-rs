
long sqlite3ExprColUsed_isra_0(short param_1,long param_2)

{
  long lVar1;
  
  if (((*(byte *)(param_2 + 0x30) & 0x60) == 0) ||
     ((*(byte *)((long)param_1 * 0x10 + *(long *)(param_2 + 8) + 0xe) & 0x60) == 0)) {
    if (0x3f < param_1) {
      param_1 = 0x3f;
    }
    return 1L << ((byte)param_1 & 0x3f);
  }
  lVar1 = -1;
  if (*(short *)(param_2 + 0x36) < 0x40) {
    lVar1 = (1L << ((byte)*(short *)(param_2 + 0x36) & 0x3f)) + -1;
  }
  return lVar1;
}

