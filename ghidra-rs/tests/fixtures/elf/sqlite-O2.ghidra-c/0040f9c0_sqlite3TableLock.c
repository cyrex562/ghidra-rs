
void sqlite3TableLock(long *param_1,int param_2)

{
  if ((param_2 == 1) ||
     (*(char *)(*(long *)((long)param_2 * 0x20 + *(long *)(*param_1 + 0x20) + 8) + 0x11) == '\0')) {
    return;
  }
  lockTable();
  return;
}

