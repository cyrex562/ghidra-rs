
void sqlite3_free_table(long *param_1)

{
  long *plVar1;
  long *plVar2;
  
  if (param_1 == (long *)0x0) {
    return;
  }
  plVar1 = param_1 + -1;
  if (1 < (int)param_1[-1]) {
    plVar2 = param_1 + (ulong)((int)param_1[-1] - 2) + 1;
    do {
      if (*param_1 != 0) {
        sqlite3_free();
      }
      param_1 = param_1 + 1;
    } while (param_1 != plVar2);
  }
  sqlite3_free(plVar1);
  return;
}

