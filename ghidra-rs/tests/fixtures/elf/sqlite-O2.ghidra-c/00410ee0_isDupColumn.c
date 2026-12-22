
undefined8 isDupColumn(long param_1,int param_2,long param_3,int param_4)

{
  byte bVar1;
  byte bVar2;
  long lVar3;
  long lVar4;
  
  if (param_2 == 0) {
    return 0;
  }
  lVar4 = 0;
  while (*(short *)(*(long *)(param_3 + 8) + (long)param_4 * 2) !=
         *(short *)(*(long *)(param_1 + 8) + lVar4 * 2)) {
LAB_00410f20:
    lVar4 = lVar4 + 1;
    if (param_2 == lVar4) {
      return 0;
    }
  }
  lVar3 = 0;
  do {
    bVar1 = *(byte *)(*(long *)(*(long *)(param_1 + 0x40) + lVar4 * 8) + lVar3);
    bVar2 = *(byte *)(*(long *)(*(long *)(param_3 + 0x40) + (long)param_4 * 8) + lVar3);
    if (bVar1 == bVar2) {
      if (bVar1 == 0) {
        return 1;
      }
    }
    else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[bVar2]) goto LAB_00410f20;
    lVar3 = lVar3 + 1;
  } while( true );
}

