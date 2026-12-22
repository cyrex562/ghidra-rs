
void sqlite3_free(long param_1)

{
  int iVar1;
  
  if (param_1 == 0) {
    return;
  }
  if (sqlite3Config == 0) {
                    /* WARNING: Could not recover jumptable at 0x00407228. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_004d9188)();
    return;
  }
  iVar1 = (*DAT_004d9198)();
  DAT_004db8e8 = DAT_004db8e8 + -1;
  sqlite3Stat = sqlite3Stat - iVar1;
                    /* WARNING: Could not recover jumptable at 0x0040721c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_004d9188)(param_1);
  return;
}

