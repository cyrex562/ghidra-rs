
int __cdecl table_lookup(uint param_1)

{
  int iVar1;
  
                    /* 0x18d0  36  table_lookup */
  iVar1 = FUN_10002660((int)(&PTR_DAT_100360ec)[param_1 & 3]);
  return iVar1 + *(int *)(&DAT_100360cc + (param_1 & 7) * 4);
}

