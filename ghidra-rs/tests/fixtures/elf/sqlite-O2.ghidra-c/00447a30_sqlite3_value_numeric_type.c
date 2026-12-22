
char sqlite3_value_numeric_type(long param_1)

{
  if (aType_70[*(ushort *)(param_1 + 8) & 0x3f] == '\x03') {
    applyNumericAffinity(param_1,0);
    return aType_70[*(ushort *)(param_1 + 8) & 0x3f];
  }
  return aType_70[*(ushort *)(param_1 + 8) & 0x3f];
}

