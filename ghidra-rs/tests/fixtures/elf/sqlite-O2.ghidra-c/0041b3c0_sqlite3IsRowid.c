
undefined8 sqlite3IsRowid(byte *param_1)

{
  byte bVar1;
  byte *pbVar2;
  char *pcVar3;
  byte *pbVar4;
  
  pbVar2 = &DAT_004b70bf;
  pbVar4 = param_1;
  do {
    bVar1 = *pbVar4;
    if (bVar1 == *pbVar2) {
      if (bVar1 == 0) {
        return 1;
      }
    }
    else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar2]) {
      pcVar3 = "ROWID";
      pbVar4 = param_1;
      do {
        bVar1 = *pbVar4;
        if (bVar1 == *pcVar3) {
          if (bVar1 == 0) {
            return 1;
          }
        }
        else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[(byte)*pcVar3]) {
          pbVar4 = &DAT_004b70cd;
          do {
            bVar1 = *param_1;
            if (bVar1 == *pbVar4) {
              if (bVar1 == 0) {
                return 1;
              }
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar4]) {
              return 0;
            }
            param_1 = param_1 + 1;
            pbVar4 = pbVar4 + 1;
          } while( true );
        }
        pbVar4 = pbVar4 + 1;
        pcVar3 = pcVar3 + 1;
      } while( true );
    }
    pbVar4 = pbVar4 + 1;
    pbVar2 = pbVar2 + 1;
  } while( true );
}

