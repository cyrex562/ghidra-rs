
undefined8 isDupColumn(long param_1,uint param_2,long param_3,int param_4)

{
  byte bVar1;
  ulong uVar2;
  byte *pbVar3;
  byte *pbVar4;
  
  if (0 < (int)param_2) {
    uVar2 = 0;
    do {
      if (*(short *)(*(long *)(param_1 + 8) + uVar2 * 2) ==
          *(short *)(*(long *)(param_3 + 8) + (long)param_4 * 2)) {
        pbVar3 = *(byte **)(*(long *)(param_1 + 0x40) + uVar2 * 8);
        pbVar4 = *(byte **)(*(long *)(param_3 + 0x40) + (long)param_4 * 8);
        do {
          bVar1 = *pbVar3;
          if (bVar1 == *pbVar4) {
            if (bVar1 == 0) {
              return 1;
            }
          }
          else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar4]) break;
          pbVar3 = pbVar3 + 1;
          pbVar4 = pbVar4 + 1;
        } while( true );
      }
      uVar2 = uVar2 + 1;
    } while (uVar2 != param_2);
  }
  return 0;
}

