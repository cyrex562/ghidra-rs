
void sqlite3WalkerDepthDecrease(long param_1)

{
  *(int *)(param_1 + 0x20) = *(int *)(param_1 + 0x20) + -1;
  return;
}

