
undefined8 sqlite3MatchEName(long param_1,byte *param_2,byte *param_3,byte *param_4)

{
  byte bVar1;
  char cVar2;
  uint uVar3;
  byte *pbVar4;
  long lVar5;
  long lVar6;
  ulong uVar7;
  byte *pbVar8;
  byte *pbVar9;
  char cVar10;
  
  if ((*(byte *)(param_1 + 0x11) & 3) != 2) {
    return 0;
  }
  pbVar4 = *(byte **)(param_1 + 8);
  lVar5 = 0;
  bVar1 = *pbVar4;
  while ((bVar1 != 0 && (bVar1 != 0x2e))) {
    lVar5 = lVar5 + 1;
    bVar1 = pbVar4[lVar5];
  }
  if (param_4 != (byte *)0x0) {
    if (lVar5 != 0) {
      uVar7 = lVar5 + 1;
      pbVar8 = param_4;
      pbVar9 = pbVar4;
      do {
        if ((ulong)*pbVar9 == 0) {
          cVar10 = '\0';
          cVar2 = sqlite3UpperToLower[*pbVar8];
LAB_010af69c:
          if (cVar10 != cVar2) {
            return 0;
          }
          break;
        }
        cVar10 = sqlite3UpperToLower[*pbVar9];
        cVar2 = sqlite3UpperToLower[*pbVar8];
        if (cVar10 != cVar2) goto LAB_010af69c;
        uVar3 = (int)uVar7 - 1;
        uVar7 = (ulong)uVar3;
        pbVar8 = pbVar8 + 1;
        pbVar9 = pbVar9 + 1;
      } while (1 < uVar3);
    }
    if (param_4[lVar5] != 0) {
      return 0;
    }
  }
  pbVar8 = pbVar4 + lVar5;
  lVar6 = 0;
  while ((pbVar4[lVar5 + lVar6 + 1] != 0 && (pbVar4[lVar5 + lVar6 + 1] != 0x2e))) {
    lVar6 = lVar6 + 1;
  }
  if (param_3 != (byte *)0x0) {
    if (lVar6 != 0) {
      uVar7 = lVar6 + 1;
      pbVar9 = param_3;
      do {
        pbVar8 = pbVar8 + 1;
        if ((ulong)*pbVar8 == 0) {
          cVar10 = '\0';
          cVar2 = sqlite3UpperToLower[*pbVar9];
LAB_010af728:
          if (cVar10 != cVar2) {
            return 0;
          }
          break;
        }
        cVar10 = sqlite3UpperToLower[*pbVar8];
        cVar2 = sqlite3UpperToLower[*pbVar9];
        if (cVar10 != cVar2) goto LAB_010af728;
        uVar3 = (int)uVar7 - 1;
        uVar7 = (ulong)uVar3;
        pbVar9 = pbVar9 + 1;
      } while (1 < uVar3);
    }
    if (param_3[lVar6] != 0) {
      return 0;
    }
  }
  if (param_2 == (byte *)0x0) {
    return 1;
  }
  pbVar4 = pbVar4 + lVar6 + lVar5 + 2;
  do {
    bVar1 = *pbVar4;
    if (bVar1 == *param_2) {
      if (bVar1 == 0) {
        return 1;
      }
    }
    else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*param_2]) {
      return 0;
    }
    param_2 = param_2 + 1;
    pbVar4 = pbVar4 + 1;
  } while( true );
}

