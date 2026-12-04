
ulonglong FUN_140008230(byte *param_1,void *param_2,ulonglong param_3,size_t param_4)

{
  ulonglong uVar1;
  void *pvVar2;
  ulonglong uVar3;
  byte *pbVar4;
  bool bVar5;
  
  bVar5 = (*param_1 & 1) != 0;
  pbVar4 = param_1 + 1;
  if (bVar5) {
    pbVar4 = *(byte **)(param_1 + 0x10);
  }
  uVar1 = (ulonglong)(*param_1 >> 1);
  if (bVar5) {
    uVar1 = *(ulonglong *)(param_1 + 8);
  }
  uVar3 = param_3 + 1;
  if (uVar1 <= param_3) {
    uVar3 = uVar1;
  }
  do {
    if (uVar3 == 0) {
      return 0xffffffffffffffff;
    }
    pvVar2 = memchr(param_2,(int)(char)pbVar4[uVar3 - 1],param_4);
    uVar3 = uVar3 - 1;
  } while (pvVar2 != (void *)0x0);
  return uVar3;
}

