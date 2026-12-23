
ulonglong FUN_14001c700(longlong param_1,char *param_2,ulonglong param_3)

{
  byte *pbVar1;
  ulonglong uVar2;
  ulonglong local_18;
  
  pbVar1 = (byte *)FUN_14001c3f0(param_1,param_2);
  if (pbVar1 != (byte *)0x0) {
    uVar2 = FUN_14001c740(pbVar1,&local_18);
    if ((int)uVar2 == 0) {
      param_3 = local_18;
    }
  }
  return param_3;
}

