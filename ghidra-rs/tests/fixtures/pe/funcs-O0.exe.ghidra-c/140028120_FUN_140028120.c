
undefined8 FUN_140028120(undefined8 param_1,int param_2)

{
  byte bVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  
  bVar1 = (byte)param_2;
  iVar2 = (int)((ulonglong)param_1 >> 0x20);
  if (param_2 < 0x20) {
    if (param_2 == 0) {
      return param_1;
    }
    iVar4 = iVar2 >> (bVar1 & 0x1f);
    uVar3 = (uint)param_1 >> (bVar1 & 0x1f) | iVar2 << (-bVar1 & 0x1f);
  }
  else {
    iVar4 = iVar2 >> 0x1f;
    uVar3 = iVar2 >> (bVar1 & 0x1f);
  }
  return CONCAT44(iVar4,uVar3);
}

