
void sqlite3_free_table(long *param_1)

{
  int iVar1;
  ulong *puVar2;
  long lVar3;
  long lVar4;
  
  if (param_1 == (long *)0x0) {
    return;
  }
  puVar2 = (ulong *)(param_1 + -1);
  if (1 < (int)*puVar2) {
    lVar4 = (*puVar2 & 0x7fffffff) - 1;
    do {
      lVar3 = *param_1;
      if (lVar3 != 0) {
        if (sqlite3Config != 0) {
          iVar1 = (*DAT_01118580)(lVar3);
          sqlite3Stat = sqlite3Stat - iVar1;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(lVar3);
      }
      lVar4 = lVar4 + -1;
      param_1 = param_1 + 1;
    } while (lVar4 != 0);
  }
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(puVar2);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x01042e2c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(puVar2);
  return;
}

