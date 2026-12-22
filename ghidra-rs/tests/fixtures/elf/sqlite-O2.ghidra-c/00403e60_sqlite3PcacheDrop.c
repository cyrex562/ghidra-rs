
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void sqlite3PcacheDrop(undefined8 *param_1)

{
  int *piVar1;
  long lVar2;
  undefined8 uVar3;
  
  if ((*(byte *)((long)param_1 + 0x34) & 2) != 0) {
    pcacheManageDirtyList(param_1,1);
  }
  lVar2 = param_1[3];
  uVar3 = *param_1;
  piVar1 = (int *)(lVar2 + 0x18);
  *piVar1 = *piVar1 + -1;
                    /* WARNING: Could not recover jumptable at 0x00403e82. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_DAT_004d9248)(*(undefined8 *)(lVar2 + 0x40),uVar3,1);
  return;
}

