
void sqlite3InvalidFunction(undefined8 *param_1)

{
  int iVar1;
  long lVar2;
  
  lVar2 = sqlite3_mprintf("unable to use function %s in the requested context",
                          *(undefined8 *)(param_1[1] + 8));
  *(undefined4 *)((long)param_1 + 0x24) = 1;
  sqlite3VdbeMemSetStr(*param_1,lVar2,0xffffffffffffffff,1,0xffffffffffffffff);
  if (lVar2 == 0) {
    return;
  }
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(lVar2);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x01046c00. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(lVar2);
  return;
}

