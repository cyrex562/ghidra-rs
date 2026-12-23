
void FUN_00429d78(uint param_1,uint param_2,int *param_3)

{
  uint uVar1;
  ushort uVar2;
  ushort uVar3;
  uint uVar4;
  int iVar5;
  
  uVar1 = param_2 & 0x7fffffff;
  if (uVar1 - 0x100000 < 0x7fe00000) {
    iVar5 = param_1 << 0xb;
    uVar2 = (ushort)(uVar1 >> 0x14) + 0x3c00;
    uVar1 = param_2 << 0xb | param_1 >> 0x15 | 0x80000000;
  }
  else if (uVar1 < 0x7ff00000) {
    if (param_1 == 0 && uVar1 == 0) {
      iVar5 = 0;
      uVar1 = 0;
      uVar2 = 0;
    }
    else {
      iVar5 = LZCOUNT(param_1) + 0x20;
      if (uVar1 != 0) {
        iVar5 = LZCOUNT(uVar1);
      }
      uVar4 = iVar5 + 0x75U & 0x7f;
      uVar2 = 0x34 - (short)uVar4;
      uVar3 = (ushort)(uVar1 << (0x20 - uVar2 & 0xff)) | (ushort)(param_1 >> (uVar2 & 0xff));
      if (-1 < (int)(uVar2 - 0x20)) {
        uVar3 = (ushort)(uVar1 >> (uVar2 - 0x20 & 0xff));
      }
      iVar5 = param_1 << uVar4 + 0xb;
      uVar1 = uVar1 << uVar4 + 0xb | param_1 >> (0x15 - uVar4 & 0xff);
      if (-1 < (int)(uVar4 - 0x15)) {
        iVar5 = 0;
        uVar1 = param_1 << (uVar4 - 0x15 & 0xff);
      }
      uVar2 = uVar3 ^ 1 | 0x3c01U - (short)uVar4;
      uVar1 = uVar1 | 0x80000000;
    }
  }
  else {
    iVar5 = param_1 << 0xb;
    uVar2 = 0x7fff;
    uVar1 = param_2 << 0xb | param_1 >> 0x15 | 0x80000000;
  }
  *param_3 = iVar5;
  param_3[1] = uVar1;
  if (0x7fffffff < param_2) {
    uVar2 = uVar2 | 0x8000;
  }
  *(ushort *)(param_3 + 2) = uVar2;
  return;
}

