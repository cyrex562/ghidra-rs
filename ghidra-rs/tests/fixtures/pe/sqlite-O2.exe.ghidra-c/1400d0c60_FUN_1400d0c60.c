
int FUN_1400d0c60(undefined8 param_1,int param_2,longlong param_3,int param_4,longlong param_5)

{
  int iVar1;
  byte bVar2;
  longlong lVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  
  iVar1 = param_2 - param_4;
  iVar5 = param_4;
  if (param_2 < param_4) {
    iVar5 = param_2;
  }
  if (param_3 == 0) {
    iVar5 = -(uint)(param_5 != 0);
LAB_1400d0ced:
    iVar1 = param_2 - param_4;
    if (iVar5 != 0) {
      iVar1 = iVar5;
    }
  }
  else if (param_5 == 0) {
    iVar1 = 1;
  }
  else if (0 < iVar5) {
    uVar6 = iVar5 + 1;
    lVar3 = 0;
    do {
      if ((ulonglong)*(byte *)(param_3 + lVar3) == 0) {
        bVar2 = (&DAT_1400fd2b0)[*(byte *)(param_5 + lVar3)];
        uVar4 = 0;
LAB_1400d0ce8:
        iVar5 = uVar4 - bVar2;
        goto LAB_1400d0ced;
      }
      uVar4 = (uint)(byte)(&DAT_1400fd2b0)[*(byte *)(param_3 + lVar3)];
      bVar2 = (&DAT_1400fd2b0)[*(byte *)(param_5 + lVar3)];
      if ((&DAT_1400fd2b0)[*(byte *)(param_3 + lVar3)] != bVar2) goto LAB_1400d0ce8;
      uVar6 = uVar6 - 1;
      lVar3 = lVar3 + 1;
    } while (1 < uVar6);
  }
  return iVar1;
}

