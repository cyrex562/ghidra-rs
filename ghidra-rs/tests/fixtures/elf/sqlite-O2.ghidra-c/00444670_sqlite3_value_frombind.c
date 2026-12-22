
byte sqlite3_value_frombind(long param_1)

{
  return *(byte *)(param_1 + 8) >> 6 & 1;
}

