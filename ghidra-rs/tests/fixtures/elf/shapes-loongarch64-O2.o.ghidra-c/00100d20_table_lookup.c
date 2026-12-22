
long table_lookup(ulong param_1)

{
  int iVar1;
  int iVar2;
  
  iVar1 = *(int *)((param_1 & 7) * 4 + 0x100000);
  iVar2 = FUN_ram_00100d5c(*(undefined8 *)((param_1 & 3) * 8 + 0x100000));
  return (long)(iVar1 + iVar2);
}

