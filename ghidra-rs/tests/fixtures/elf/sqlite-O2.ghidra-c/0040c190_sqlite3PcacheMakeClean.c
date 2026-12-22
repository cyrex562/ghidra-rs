
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void sqlite3PcacheMakeClean(undefined8 *param_1)

{
  pcacheManageDirtyList(param_1,1);
  *(ushort *)((long)param_1 + 0x34) = *(ushort *)((long)param_1 + 0x34) & 0xfff1 | 1;
  if ((*(short *)((long)param_1 + 0x36) == 0) && (*(char *)(param_1[3] + 0x2c) != '\0')) {
                    /* WARNING: Could not recover jumptable at 0x0040c1d7. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*_DAT_004d9248)(*(undefined8 *)(param_1[3] + 0x40),*param_1,0);
    return;
  }
  return;
}

