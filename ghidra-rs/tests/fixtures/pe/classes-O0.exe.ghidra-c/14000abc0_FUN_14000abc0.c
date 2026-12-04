
ulonglong FUN_14000abc0(byte *param_1,void *param_2,ulonglong param_3,size_t param_4)

{
  void *pvVar1;
  ulonglong uVar2;
  byte *pbVar3;
  bool bVar4;
  
  bVar4 = (*param_1 & 1) != 0;
  pbVar3 = param_1 + 1;
  if (bVar4) {
    pbVar3 = *(byte **)(param_1 + 0x10);
  }
  uVar2 = (ulonglong)(*param_1 >> 1);
  if (bVar4) {
    uVar2 = *(ulonglong *)(param_1 + 8);
  }
  if (param_3 < uVar2) {
    do {
      pvVar1 = memchr(param_2,(int)(char)pbVar3[param_3],param_4);
      if (pvVar1 == (void *)0x0) {
        return param_3;
      }
      param_3 = param_3 + 1;
    } while (uVar2 != param_3);
  }
  return 0xffffffffffffffff;
}

