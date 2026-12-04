
ulonglong FUN_1400353d0(ulonglong *param_1,int param_2)

{
  byte bVar1;
  ulonglong uVar2;
  
  bVar1 = (byte)param_2;
  if (param_2 < 0x40) {
    uVar2 = *param_1;
    if (param_2 != 0) {
      uVar2 = uVar2 >> (bVar1 & 0x3f) | param_1[1] << (-bVar1 & 0x3f);
    }
  }
  else {
    uVar2 = (longlong)param_1[1] >> (bVar1 & 0x3f);
  }
  return uVar2;
}

