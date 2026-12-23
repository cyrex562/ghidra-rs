
bool sqlite3_vtab_nochange(long *param_1)

{
  return ((*(ushort *)(*param_1 + 8) ^ 0xffff) & 0x4001) == 0;
}

