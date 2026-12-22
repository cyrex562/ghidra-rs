
int sqlite3FindDbName(long param_1,byte *param_2)

{
  byte bVar1;
  long lVar2;
  byte *pbVar3;
  int iVar4;
  long *plVar5;
  
  if (param_2 == (byte *)0x0) {
    return -1;
  }
  iVar4 = *(int *)(param_1 + 0x28) + -1;
  if (iVar4 < 0) {
    return iVar4;
  }
  for (plVar5 = (long *)((long)iVar4 * 0x20 + *(long *)(param_1 + 0x20)); *plVar5 == 0;
      plVar5 = plVar5 + -4) {
LAB_00411608:
    if (iVar4 == 0) {
      pbVar3 = &DAT_004b709e;
      do {
        bVar1 = *pbVar3;
        if (bVar1 == *param_2) {
          if (bVar1 == 0) {
            return 0;
          }
        }
        else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*param_2]) {
          return -1;
        }
        pbVar3 = pbVar3 + 1;
        param_2 = param_2 + 1;
      } while( true );
    }
    iVar4 = iVar4 + -1;
  }
  lVar2 = 0;
  do {
    bVar1 = *(byte *)(*plVar5 + lVar2);
    if (bVar1 == param_2[lVar2]) {
      if (bVar1 == 0) {
        return iVar4;
      }
    }
    else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[param_2[lVar2]]) goto LAB_00411608;
    lVar2 = lVar2 + 1;
  } while( true );
}

