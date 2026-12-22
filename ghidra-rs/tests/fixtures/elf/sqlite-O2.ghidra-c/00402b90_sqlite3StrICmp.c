
void sqlite3StrICmp(long param_1,long param_2)

{
  byte bVar1;
  long lVar2;
  
  lVar2 = 0;
  do {
    bVar1 = *(byte *)(param_1 + lVar2);
    if (bVar1 == *(byte *)(param_2 + lVar2)) {
      if (bVar1 == 0) {
        return;
      }
    }
    else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(param_2 + lVar2)]) {
      return;
    }
    lVar2 = lVar2 + 1;
  } while( true );
}

