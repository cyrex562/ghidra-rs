
void sqlite3_free_filename(long param_1)

{
  int iVar1;
  char *pcVar2;
  
  if (param_1 == 0) {
    return;
  }
  for (pcVar2 = (char *)(param_1 + -4);
      (((pcVar2[3] != '\0' || (pcVar2[2] != '\0')) || (pcVar2[1] != '\0')) || (*pcVar2 != '\0'));
      pcVar2 = pcVar2 + -1) {
  }
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(pcVar2);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0104a6dc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(pcVar2);
  return;
}

