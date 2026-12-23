
uint sqlite3MemRoundup(int param_1)

{
  return param_1 + 7U & 0xfffffff8;
}

