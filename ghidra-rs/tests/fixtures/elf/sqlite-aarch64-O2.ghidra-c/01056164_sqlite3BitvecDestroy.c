
void sqlite3BitvecDestroy(long param_1)

{
  int iVar1;
  long lVar2;
  
  if (param_1 == 0) {
    return;
  }
  if (*(int *)(param_1 + 8) != 0) {
    lVar2 = 0x10;
    do {
      sqlite3BitvecDestroy(*(undefined8 *)(param_1 + lVar2));
      lVar2 = lVar2 + 8;
    } while (lVar2 != 0x200);
  }
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(param_1);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x010561e8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_1);
  return;
}

