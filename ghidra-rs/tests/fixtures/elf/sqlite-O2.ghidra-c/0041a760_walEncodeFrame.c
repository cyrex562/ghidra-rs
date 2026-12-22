
void walEncodeFrame(long param_1,uint param_2,uint param_3,undefined8 param_4,uint *param_5)

{
  uint uVar1;
  long lVar2;
  bool bVar3;
  
  *param_5 = param_2 >> 0x18 | (param_2 & 0xff0000) >> 8 | (param_2 & 0xff00) << 8 | param_2 << 0x18
  ;
  param_5[1] = param_3 >> 0x18 | (param_3 & 0xff0000) >> 8 | (param_3 & 0xff00) << 8 |
               param_3 << 0x18;
  if (*(int *)(param_1 + 0x7c) == 0) {
    lVar2 = param_1 + 0x60;
    *(undefined8 *)(param_5 + 2) = *(undefined8 *)(param_1 + 0x68);
    bVar3 = *(char *)(param_1 + 0x55) == '\0';
    walChecksumBytes(bVar3,param_5,8,lVar2);
    walChecksumBytes(bVar3,param_4,*(undefined4 *)(param_1 + 0x38),lVar2);
    uVar1 = *(uint *)(param_1 + 0x60);
    param_5[4] = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18;
    uVar1 = *(uint *)(param_1 + 100);
    param_5[5] = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18;
    return;
  }
  *(undefined1 (*) [16])(param_5 + 2) = (undefined1  [16])0x0;
  return;
}

