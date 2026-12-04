
ulonglong FUN_14000ab30(byte *param_1,void *param_2,ulonglong param_3,size_t param_4)

{
  byte bVar1;
  byte *pbVar2;
  ulonglong uVar3;
  void *pvVar4;
  ulonglong uVar5;
  
  bVar1 = *param_1;
  if ((bVar1 & 1) == 0) {
    pbVar2 = param_1 + 1;
  }
  else {
    pbVar2 = *(byte **)(param_1 + 0x10);
  }
  if (param_4 == 0) {
LAB_14000aba1:
    uVar5 = 0xffffffffffffffff;
  }
  else {
    if ((bVar1 & 1) == 0) {
      uVar3 = (ulonglong)(bVar1 >> 1);
    }
    else {
      uVar3 = *(ulonglong *)(param_1 + 8);
    }
    uVar5 = param_3 + 1;
    if (uVar3 <= param_3) {
      uVar5 = uVar3;
    }
    do {
      if (uVar5 == 0) goto LAB_14000aba1;
      pvVar4 = memchr(param_2,(int)(char)pbVar2[uVar5 - 1],param_4);
      uVar5 = uVar5 - 1;
    } while (pvVar4 == (void *)0x0);
  }
  return uVar5;
}

