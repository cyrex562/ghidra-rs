
undefined8 getLockingMode(byte *param_1)

{
  byte bVar1;
  char *pcVar2;
  byte *pbVar3;
  
  if (param_1 == (byte *)0x0) {
    return 0xffffffff;
  }
  pcVar2 = "exclusive";
  pbVar3 = param_1;
  do {
    bVar1 = *pbVar3;
    if (bVar1 == *pcVar2) {
      if (bVar1 == 0) {
        return 1;
      }
    }
    else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[(byte)*pcVar2]) {
      pcVar2 = "normal";
      do {
        bVar1 = *param_1;
        if (bVar1 == *pcVar2) {
          if (bVar1 == 0) {
            return 0;
          }
        }
        else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[(byte)*pcVar2]) {
          return 0xffffffff;
        }
        param_1 = param_1 + 1;
        pcVar2 = pcVar2 + 1;
      } while( true );
    }
    pbVar3 = pbVar3 + 1;
    pcVar2 = pcVar2 + 1;
  } while( true );
}

