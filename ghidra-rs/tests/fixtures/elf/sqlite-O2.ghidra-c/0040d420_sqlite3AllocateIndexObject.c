
void sqlite3AllocateIndexObject(undefined8 param_1,short param_2,int param_3,long *param_4)

{
  long lVar1;
  long lVar2;
  int iVar3;
  long lVar4;
  int iVar5;
  
  iVar3 = (int)param_2;
  iVar5 = (iVar3 + 7 + (iVar3 + 1 + (int)param_2) * 2 & 0xfffffff8U) + 0x70 + iVar3 * 8;
  param_3 = param_3 + iVar5;
  lVar2 = sqlite3DbMallocZero(param_1,(long)param_3,param_3);
  if (lVar2 != 0) {
    lVar1 = (long)(iVar3 + 1) * 2;
    *(short *)(lVar2 + 0x60) = param_2;
    *(long *)(lVar2 + 0x40) = lVar2 + 0x70;
    lVar4 = lVar2 + 0x70 + (long)param_2 * 8;
    *(long *)(lVar2 + 0x10) = lVar4;
    lVar4 = lVar4 + lVar1;
    *(long *)(lVar2 + 8) = lVar4;
    *(long *)(lVar2 + 0x38) = lVar4 + -2 + lVar1;
    *(short *)(lVar2 + 0x5e) = param_2 + -1;
    *param_4 = iVar5 + lVar2;
  }
  return;
}

