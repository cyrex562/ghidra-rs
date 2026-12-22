
bool sqlite3_expired(long param_1)

{
  bool bVar1;
  
  bVar1 = true;
  if (param_1 != 0) {
    bVar1 = (*(byte *)(param_1 + 0xce) & 3) != 0;
  }
  return bVar1;
}

