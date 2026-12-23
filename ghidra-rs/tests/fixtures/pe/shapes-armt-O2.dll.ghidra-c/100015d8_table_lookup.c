
int table_lookup(uint param_1)

{
  int iVar1;
  int iVar2;
  
                    /* 0x15d9  36  table_lookup */
  iVar2 = *(int *)(&DAT_1002c014 + (param_1 & 7) * 4);
  iVar1 = FUN_10002194((int)(&PTR_DAT_1002c034)[param_1 & 3]);
  return iVar1 + iVar2;
}

