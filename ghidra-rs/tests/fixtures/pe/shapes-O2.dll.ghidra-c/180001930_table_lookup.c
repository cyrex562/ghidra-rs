
int table_lookup(uint param_1)

{
  int iVar1;
  
                    /* 0x1930  36  table_lookup */
  iVar1 = FUN_180002880((longlong)
                        (&DAT_18002a120 + *(int *)(&DAT_18002a120 + (ulonglong)(param_1 & 3) * 4)));
  return iVar1 + *(int *)(&DAT_18002a100 + (ulonglong)(param_1 & 7) * 4);
}

