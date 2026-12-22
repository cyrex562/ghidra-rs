
int sqlite3ColumnIndex(long param_1,byte *param_2)

{
  byte bVar1;
  long lVar2;
  byte *pbVar3;
  long *plVar4;
  int iVar5;
  char cVar6;
  
  if ((param_2 == (byte *)0x0) || (bVar1 = *param_2, bVar1 == 0)) {
    cVar6 = '\0';
  }
  else {
    cVar6 = '\0';
    pbVar3 = param_2;
    do {
      pbVar3 = pbVar3 + 1;
      cVar6 = cVar6 + sqlite3UpperToLower[bVar1];
      bVar1 = *pbVar3;
    } while (bVar1 != 0);
  }
  if (0 < *(short *)(param_1 + 0x36)) {
    plVar4 = *(long **)(param_1 + 8);
    iVar5 = 0;
    do {
      if (*(char *)((long)plVar4 + 0xb) == cVar6) {
        lVar2 = 0;
        do {
          bVar1 = *(byte *)(*plVar4 + lVar2);
          if (bVar1 == param_2[lVar2]) {
            if (bVar1 == 0) {
              return iVar5;
            }
          }
          else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[param_2[lVar2]]) break;
          lVar2 = lVar2 + 1;
        } while( true );
      }
      iVar5 = iVar5 + 1;
      plVar4 = plVar4 + 2;
    } while (*(short *)(param_1 + 0x36) != iVar5);
  }
  return -1;
}

