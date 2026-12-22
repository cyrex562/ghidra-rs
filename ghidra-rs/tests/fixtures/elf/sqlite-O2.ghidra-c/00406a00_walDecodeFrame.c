
undefined8 walDecodeFrame(long param_1,uint *param_2,uint *param_3,undefined8 param_4,uint *param_5)

{
  uint uVar1;
  uint uVar2;
  undefined8 uVar3;
  long lVar4;
  bool bVar5;
  
  if ((*(long *)(param_1 + 0x68) != *(long *)(param_5 + 2)) || (uVar1 = *param_5, uVar1 == 0)) {
    return 0;
  }
  lVar4 = param_1 + 0x60;
  bVar5 = *(char *)(param_1 + 0x55) == '\0';
  walChecksumBytes(bVar5,param_5,8,lVar4);
  walChecksumBytes(bVar5,param_4,*(undefined4 *)(param_1 + 0x38),lVar4);
  uVar2 = param_5[4];
  if ((*(uint *)(param_1 + 0x60) ==
       (uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18)) &&
     (uVar2 = param_5[5],
     *(uint *)(param_1 + 100) ==
     (uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18))) {
    *param_2 = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18;
    uVar1 = param_5[1];
    *param_3 = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18;
    uVar3 = 1;
  }
  else {
    uVar3 = 0;
  }
  return uVar3;
}

