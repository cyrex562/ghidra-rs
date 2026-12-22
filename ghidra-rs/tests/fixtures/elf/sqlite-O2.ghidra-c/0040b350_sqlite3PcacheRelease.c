
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void sqlite3PcacheRelease(undefined8 *param_1)

{
  short *psVar1;
  long lVar2;
  
  lVar2 = param_1[3];
  *(int *)(lVar2 + 0x18) = *(int *)(lVar2 + 0x18) + -1;
  psVar1 = (short *)((long)param_1 + 0x36);
  *psVar1 = *psVar1 + -1;
  if (*psVar1 == 0) {
    if ((*(byte *)((long)param_1 + 0x34) & 1) == 0) {
      pcacheManageDirtyList(param_1,3);
      return;
    }
    if (*(char *)(lVar2 + 0x2c) != '\0') {
                    /* WARNING: Could not recover jumptable at 0x0040b374. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (*_DAT_004d9248)(*(undefined8 *)(lVar2 + 0x40),*param_1,0);
      return;
    }
  }
  return;
}

