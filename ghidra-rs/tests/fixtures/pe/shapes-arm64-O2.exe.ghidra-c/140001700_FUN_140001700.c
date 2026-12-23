
int FUN_140001700(uint param_1)

{
  int iVar1;
  longlong lVar2;
  
  iVar1 = *(int *)(&DAT_140025020 + (ulonglong)(param_1 & 7) * 4);
  lVar2 = FUN_1400028ac((longlong)
                        (&DAT_140025040 + *(int *)(&DAT_140025040 + (ulonglong)(param_1 & 3) * 4)));
  return iVar1 + (int)lVar2;
}

