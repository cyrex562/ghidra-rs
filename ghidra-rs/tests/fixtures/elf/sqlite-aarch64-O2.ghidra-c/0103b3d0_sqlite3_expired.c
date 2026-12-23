
bool sqlite3_expired(long param_1)

{
  if (param_1 == 0) {
    return true;
  }
  return (*(ushort *)(param_1 + 0xce) & 3) != 0;
}

