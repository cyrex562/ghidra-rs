
void sqlite3GetVdbe_part_0(long *param_1)

{
  if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
    *(undefined1 *)((long)param_1 + 0x23) = 1;
    sqlite3VdbeCreate();
    return;
  }
  sqlite3VdbeCreate();
  return;
}

