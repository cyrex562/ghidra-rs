
void sqlite3_free(long param_1)

{
  int iVar1;
  
  if (param_1 == 0) {
    return;
  }
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)();
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x01031d84. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_1);
  return;
}

