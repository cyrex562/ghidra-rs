
void sqlite3OsCloseFree(long *param_1)

{
  int iVar1;
  
  if (*param_1 != 0) {
    (**(code **)(*param_1 + 8))(param_1);
    *param_1 = 0;
  }
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(param_1);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0106109c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_1);
  return;
}

