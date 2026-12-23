
void FUN_1400aac10(byte *param_1,uint param_2,longlong param_3)

{
  byte bVar1;
  char cVar2;
  undefined3 extraout_var;
  byte *pbVar3;
  int iVar4;
  
  bVar1 = *param_1;
  while (bVar1 == 0x2c) {
    FUN_1400aac10(*(byte **)(param_1 + 0x10),param_2,param_3);
    param_1 = *(byte **)(param_1 + 0x18);
    bVar1 = *param_1;
  }
  if (0 < *(int *)(param_3 + 0x14)) {
    pbVar3 = (byte *)(*(longlong *)(param_3 + 0x20) + 0x12);
    iVar4 = 0;
    do {
      if (((*pbVar3 & 4) == 0) &&
         (cVar2 = FUN_14007c680((longlong *)0x0,*(byte **)(pbVar3 + -0x12),param_1,
                                (ulonglong)param_2), CONCAT31(extraout_var,cVar2) == 0)) {
        *pbVar3 = *pbVar3 | 4;
      }
      iVar4 = iVar4 + 1;
      pbVar3 = pbVar3 + 0x38;
    } while (iVar4 < *(int *)(param_3 + 0x14));
  }
  return;
}

