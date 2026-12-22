
long _table_lookup(ulong param_1)

{
  int iVar1;
  usize uVar2;
  
                    /* local function entry for global function table_lookup at {@address 01012f30}
                        */
  iVar1 = *(int *)((param_1 & 7) * 4 + 0x1020550);
  uVar2 = strlen(*(c_char **)((param_1 & 3) * 8 + 0x1020570));
  return (long)(iVar1 + (int)uVar2);
}

