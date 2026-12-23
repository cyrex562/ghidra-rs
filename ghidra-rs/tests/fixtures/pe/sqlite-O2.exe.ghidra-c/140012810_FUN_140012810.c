
ulonglong FUN_140012810(byte *param_1,uint param_2,uint param_3,longlong *param_4)

{
  int iVar1;
  uint uVar2;
  ulonglong uVar3;
  undefined4 extraout_var;
  byte bVar4;
  byte *pbVar5;
  
  bVar4 = *param_1;
  if (2 < bVar4) {
    uVar3 = FUN_140045e00(param_1);
    if ((int)uVar3 != 0) {
      return uVar3;
    }
    bVar4 = *param_1;
  }
  uVar3 = 4;
  if (bVar4 == 0) {
    pbVar5 = *(byte **)(*(longlong *)(param_1 + 0x20) + 0x10);
    if (pbVar5 != (byte *)0x0) {
      iVar1 = *(int *)(param_1 + 0x50);
      do {
        if ((pbVar5 != param_1) && ((iVar1 == 0 || (*(int *)(pbVar5 + 0x50) == iVar1)))) {
          FUN_14002cfc0(pbVar5,iVar1,param_1);
          bVar4 = param_1[1];
          goto LAB_140012892;
        }
        pbVar5 = *(byte **)(pbVar5 + 0x28);
      } while (pbVar5 != (byte *)0x0);
    }
    bVar4 = param_1[1] & 0xdf;
    param_1[1] = bVar4;
LAB_140012892:
    uVar3 = 8;
    if ((bVar4 & 1) != 0) {
      uVar2 = FUN_14002d250((longlong)param_1,param_2,(ulonglong)param_3,param_4,1);
      uVar3 = CONCAT44(extraout_var,uVar2);
    }
  }
  return uVar3;
}

