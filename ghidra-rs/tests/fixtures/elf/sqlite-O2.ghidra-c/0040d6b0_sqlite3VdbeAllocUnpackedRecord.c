
void sqlite3VdbeAllocUnpackedRecord(long param_1)

{
  long *plVar1;
  
  if (*(long *)(param_1 + 0x10) == 0) {
    plVar1 = (long *)sqlite3Malloc((*(ushort *)(param_1 + 6) + 1) * 0x38 + 0x18);
  }
  else {
    plVar1 = (long *)sqlite3DbMallocRawNN();
  }
  if (plVar1 != (long *)0x0) {
    *plVar1 = param_1;
    plVar1[1] = (long)(plVar1 + 3);
    *(short *)(plVar1 + 2) = *(short *)(param_1 + 6) + 1;
  }
  return;
}

