
void pcache1Truncate(long param_1,uint param_2)

{
  if (*(uint *)(param_1 + 0x2c) < param_2) {
    return;
  }
  pcache1TruncateUnsafe();
  *(uint *)(param_1 + 0x2c) = param_2 - 1;
  return;
}

