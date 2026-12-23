
undefined1  [16]
FUN_140012d6c(ulonglong param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4)

{
  bool bVar1;
  int iVar2;
  undefined1 (*pauVar3) [16];
  ulonglong local_50;
  ulonglong uStack_48;
  ulonglong local_40;
  ulonglong uStack_38;
  
  pauVar3 = (undefined1 (*) [16])&local_50;
  local_50 = param_1;
  uStack_48 = param_2;
  local_40 = param_3;
  uStack_38 = param_4;
  iVar2 = FUN_14001c208(param_1,param_2,param_1,param_2);
  if (iVar2 == 0) {
    iVar2 = FUN_14001c208(param_3,param_4,param_3,param_4);
    if (iVar2 == 0) {
      if ((longlong)(param_4 ^ param_2) < 0) {
        bVar1 = (longlong)param_2 < 0;
      }
      else {
        iVar2 = FUN_14001c208(param_1,param_2,param_3,param_4);
        bVar1 = iVar2 < 0;
      }
      pauVar3 = (undefined1 (*) [16])&local_40;
      if (!bVar1) {
        pauVar3 = (undefined1 (*) [16])&local_50;
      }
    }
  }
  else {
    pauVar3 = (undefined1 (*) [16])&local_40;
  }
  return *pauVar3;
}

