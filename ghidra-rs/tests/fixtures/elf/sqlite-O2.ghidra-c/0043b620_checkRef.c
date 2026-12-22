
undefined8 checkRef(long param_1,uint param_2)

{
  byte *pbVar1;
  uint uVar2;
  
  if (param_2 - 1 < *(uint *)(param_1 + 0x18)) {
    uVar2 = 1 << ((byte)param_2 & 7);
    if ((*(byte *)(*(long *)(param_1 + 0x10) + (ulong)(param_2 >> 3)) & uVar2) == 0) {
      if (*(int *)(*(long *)(param_1 + 0x60) + 400) == 0) {
        pbVar1 = (byte *)(*(long *)(param_1 + 0x10) + (ulong)(param_2 >> 3));
        *pbVar1 = *pbVar1 | (byte)uVar2;
        return 0;
      }
    }
    else {
      checkAppendMsg(param_1,"2nd reference to page %d",param_2);
    }
  }
  else {
    checkAppendMsg(param_1,"invalid page number %d",param_2);
  }
  return 1;
}

