
int sqlite3_stricmp(long param_1,long param_2)

{
  byte bVar1;
  long lVar2;
  
  if (param_1 == 0) {
    return -(uint)(param_2 != 0);
  }
  if (param_2 == 0) {
    return 1;
  }
  lVar2 = 0;
  do {
    bVar1 = *(byte *)(param_1 + lVar2);
    if (bVar1 == *(byte *)(param_2 + lVar2)) {
      if (bVar1 == 0) {
        return 0;
      }
    }
    else if ((uint)(byte)sqlite3UpperToLower[bVar1] -
             (uint)(byte)sqlite3UpperToLower[*(byte *)(param_2 + lVar2)] != 0) {
      return (uint)(byte)sqlite3UpperToLower[bVar1] -
             (uint)(byte)sqlite3UpperToLower[*(byte *)(param_2 + lVar2)];
    }
    lVar2 = lVar2 + 1;
  } while( true );
}

