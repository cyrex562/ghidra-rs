
void groupConcatFinalize(long param_1)

{
  long lVar1;
  
  if ((*(byte *)(*(long *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    lVar1 = createAggContext(param_1,0);
  }
  else {
    lVar1 = *(long *)(*(long *)(param_1 + 0x10) + 0x10);
  }
  if (lVar1 == 0) {
    return;
  }
  sqlite3ResultStrAccum(param_1,lVar1);
  sqlite3_free(*(undefined8 *)(lVar1 + 0x28));
  return;
}

