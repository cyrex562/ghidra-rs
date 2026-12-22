
undefined4 * sqlite3KeyInfoAlloc(long param_1,int param_2,int param_3)

{
  undefined1 uVar1;
  undefined4 *puVar2;
  
  puVar2 = (undefined4 *)sqlite3DbMallocRawNN();
  if (puVar2 == (undefined4 *)0x0) {
    sqlite3OomFault(param_1);
  }
  else {
    *(short *)((long)puVar2 + 6) = (short)param_2;
    *(short *)(puVar2 + 2) = (short)param_2 + (short)param_3;
    *(undefined4 **)(puVar2 + 6) = puVar2 + (long)(param_2 + param_3) * 2 + 8;
    uVar1 = *(undefined1 *)(param_1 + 0x60);
    *(long *)(puVar2 + 4) = param_1;
    *(undefined1 *)(puVar2 + 1) = uVar1;
    *puVar2 = 1;
    memset(puVar2 + 10,0,(long)((param_2 + param_3) * 9 + -8));
  }
  return puVar2;
}

