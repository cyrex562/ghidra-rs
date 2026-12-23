
ushort sqlite3_value_frombind(long param_1)

{
  return *(ushort *)(param_1 + 8) >> 6 & 1;
}

