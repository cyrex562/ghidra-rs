
void sqlite3_soft_heap_limit(int param_1)

{
  if (param_1 < 0) {
    param_1 = 0;
  }
  sqlite3_soft_heap_limit64((long)param_1);
  return;
}

