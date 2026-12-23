
int table_lookup(uint param_1)

{
  int iVar1;
  longlong lVar2;
  
                    /* 0x1700  36  table_lookup */
  iVar1 = *(int *)(&DAT_180025020 + (ulonglong)(param_1 & 7) * 4);
  lVar2 = FUN_180002698((longlong)
                        (&DAT_180025040 + *(int *)(&DAT_180025040 + (ulonglong)(param_1 & 3) * 4)));
  return iVar1 + (int)lVar2;
}

