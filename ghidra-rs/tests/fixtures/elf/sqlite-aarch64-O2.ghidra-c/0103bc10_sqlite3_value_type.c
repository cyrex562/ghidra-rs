
undefined1 sqlite3_value_type(long param_1)

{
  return sqlite3_value_type_aType[(ulong)*(ushort *)(param_1 + 8) & 0x3f];
}

