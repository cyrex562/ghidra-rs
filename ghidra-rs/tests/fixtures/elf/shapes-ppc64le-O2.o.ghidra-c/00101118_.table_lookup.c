
long _table_lookup(ulong param_1)

{
  int iVar1;
  long unaff_r2;
  size_t sVar2;
  
                    /* local function entry for global function table_lookup at {@address 00101110}
                        */
  iVar1 = *(int *)(unaff_r2 + (param_1 & 7) * 4 + 0x78);
  sVar2 = strlen(*(char **)(unaff_r2 + (param_1 & 3) * 8 + 0x98));
  return (long)(iVar1 + (int)sVar2);
}

