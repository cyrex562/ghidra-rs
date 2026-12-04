
int FUN_140001930(uint param_1)

{
  int iVar1;
  
  iVar1 = FUN_140002b00((longlong)
                        (&DAT_14002a120 + *(int *)(&DAT_14002a120 + (ulonglong)(param_1 & 3) * 4)));
  return iVar1 + *(int *)(&DAT_14002a100 + (ulonglong)(param_1 & 7) * 4);
}

