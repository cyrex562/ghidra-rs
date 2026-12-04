
ulonglong FUN_14000a850(byte *param_1,char param_2,ulonglong param_3)

{
  byte bVar1;
  ulonglong uVar2;
  void *pvVar3;
  byte *pbVar4;
  ulonglong uVar5;
  
  bVar1 = *param_1;
  if ((bVar1 & 1) == 0) {
    uVar5 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar5 = *(ulonglong *)(param_1 + 8);
  }
  uVar2 = 0xffffffffffffffff;
  if (param_3 <= uVar5) {
    if ((bVar1 & 1) == 0) {
      pbVar4 = param_1 + 1;
    }
    else {
      pbVar4 = *(byte **)(param_1 + 0x10);
    }
    pvVar3 = memchr(pbVar4 + param_3,(int)param_2,uVar5 - param_3);
    uVar2 = -(ulonglong)(pvVar3 == (void *)0x0) | (longlong)pvVar3 - (longlong)pbVar4;
  }
  return uVar2;
}

