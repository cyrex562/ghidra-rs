
void sqlite3VdbeMemRelease(long param_1)

{
  if (((*(byte *)(param_1 + 9) & 0x24) == 0) && (*(int *)(param_1 + 0x20) == 0)) {
    return;
  }
  vdbeMemClear();
  return;
}

