
void sqlite3_interrupt(long param_1)

{
  *(undefined4 *)(param_1 + 400) = 1;
  return;
}

