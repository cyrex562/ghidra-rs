
void pager_reset(long param_1)

{
  long lVar1;
  
  lVar1 = *(long *)(param_1 + 0x70);
  *(int *)(param_1 + 0x84) = *(int *)(param_1 + 0x84) + 1;
  for (; lVar1 != 0; lVar1 = *(long *)(lVar1 + 0x40)) {
    *(undefined4 *)(lVar1 + 0x18) = 1;
  }
  sqlite3PcacheTruncate(*(undefined8 *)(param_1 + 0x118),0);
  return;
}

