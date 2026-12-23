
undefined8 FUN_140024104(undefined8 param_1,uint param_2)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  
  iVar2 = (int)((ulonglong)param_1 >> 0x20);
  if ((int)param_2 < 0x20) {
    if (param_2 == 0) {
      return param_1;
    }
    iVar1 = iVar2 >> (param_2 & 0x1f);
    uVar3 = iVar2 << (ulonglong)(-param_2 & 0x1f) | (uint)param_1 >> (ulonglong)(param_2 & 0x1f);
  }
  else {
    iVar1 = iVar2 >> 0x1f;
    uVar3 = iVar2 >> (param_2 & 0x1f);
  }
  return CONCAT44(iVar1,uVar3);
}

