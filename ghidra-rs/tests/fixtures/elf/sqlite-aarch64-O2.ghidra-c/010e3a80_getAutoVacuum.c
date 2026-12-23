
uint getAutoVacuum(long param_1)

{
  uint uVar1;
  byte bVar2;
  long lVar3;
  uint local_14;
  
  lVar3 = 0;
  do {
    bVar2 = *(byte *)(param_1 + lVar3);
    if (bVar2 == "unix-none"[lVar3 + 5]) {
      if (bVar2 == 0) {
        return 0;
      }
    }
    else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[(byte)"unix-none"[lVar3 + 5]]) {
      lVar3 = 0;
      do {
        bVar2 = *(byte *)(param_1 + lVar3);
        if (bVar2 == "database or disk is full"[lVar3 + 0x14]) {
          if (bVar2 == 0) {
            return 1;
          }
        }
        else if (sqlite3UpperToLower[bVar2] !=
                 sqlite3UpperToLower[(byte)"database or disk is full"[lVar3 + 0x14]]) {
          lVar3 = 0;
          do {
            bVar2 = *(byte *)(param_1 + lVar3);
            if (bVar2 == "incremental"[lVar3]) {
              if (bVar2 == 0) {
                return 2;
              }
            }
            else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[(byte)"incremental"[lVar3]])
            {
              local_14 = 0;
              sqlite3GetInt32(param_1,&local_14);
              uVar1 = local_14 & 0xff;
              if (2 < local_14) {
                uVar1 = 0;
              }
              return uVar1;
            }
            lVar3 = lVar3 + 1;
          } while( true );
        }
        lVar3 = lVar3 + 1;
      } while( true );
    }
    lVar3 = lVar3 + 1;
  } while( true );
}

