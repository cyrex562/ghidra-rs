
undefined8 sqlite3WalkerDepthIncrease(long param_1)

{
  *(int *)(param_1 + 0x20) = *(int *)(param_1 + 0x20) + 1;
  return 0;
}

