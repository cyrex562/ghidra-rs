
void walRestartHdr(long param_1,undefined4 param_2)

{
  long lVar1;
  uint uVar2;
  
  lVar1 = **(long **)(param_1 + 0x30);
  uVar2 = *(uint *)(param_1 + 0x68);
  *(undefined4 *)(param_1 + 0x58) = 0;
  *(int *)(param_1 + 0x88) = *(int *)(param_1 + 0x88) + 1;
  uVar2 = (uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18) + 1;
  *(undefined4 *)(param_1 + 0x6c) = param_2;
  *(uint *)(param_1 + 0x68) =
       uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 * 0x1000000;
  walIndexWriteHdr();
  *(undefined4 *)(lVar1 + 0x60) = 0;
  *(undefined4 *)(lVar1 + 0x80) = 0;
  *(undefined4 *)(lVar1 + 0x68) = 0;
  *(undefined4 *)(lVar1 + 0x6c) = 0xffffffff;
  *(undefined4 *)(lVar1 + 0x70) = 0xffffffff;
  *(undefined4 *)(lVar1 + 0x74) = 0xffffffff;
  return;
}

