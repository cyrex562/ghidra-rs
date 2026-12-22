
undefined1 * sqlite3HexToBlob(undefined8 param_1,long param_2,ulong param_3)

{
  char cVar1;
  undefined1 *puVar2;
  undefined1 *puVar3;
  int iVar4;
  long lVar5;
  long lVar6;
  
  iVar4 = (int)param_3;
  puVar2 = (undefined1 *)
           sqlite3DbMallocRawNN
                     (param_1,(long)(((int)(((uint)(param_3 >> 0x1f) & 1) + iVar4) >> 1) + 1));
  if (puVar2 != (undefined1 *)0x0) {
    puVar3 = puVar2;
    if (0 < iVar4 + -1) {
      lVar5 = 0;
      do {
        cVar1 = *(char *)(param_2 + 1 + lVar5);
        lVar6 = lVar5 + 2;
        puVar2[(int)lVar5 >> 1] =
             ((*(char *)(param_2 + lVar5) >> 6 & 1U) * '\t' + *(char *)(param_2 + lVar5)) * '\x10' |
             (cVar1 >> 6 & 1U) * '\t' + cVar1 & 0xf;
        lVar5 = lVar6;
      } while ((int)lVar6 < iVar4 + -1);
      puVar3 = puVar2 + ((int)((iVar4 - 2U & 0xfffffffe) + 2) >> 1);
    }
    *puVar3 = 0;
  }
  return puVar2;
}

