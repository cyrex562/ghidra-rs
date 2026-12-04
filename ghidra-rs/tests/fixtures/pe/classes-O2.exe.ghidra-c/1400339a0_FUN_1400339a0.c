
void FUN_1400339a0(ulonglong *param_1,undefined4 param_2)

{
  ulonglong uVar1;
  ushort uVar2;
  ulonglong uVar3;
  int iVar4;
  ulonglong uVar5;
  undefined1 in_XMM1 [16];
  
  uVar3 = in_XMM1._0_8_;
  uVar5 = uVar3 & 0x7fffffffffffffff;
  if ((uint)(uVar5 + 0xfff0000000000000 >> 0x35) < 0x3ff) {
    uVar2 = (ushort)(uVar5 >> 0x34) + 0x3c00;
    uVar3 = uVar3 << 0xb | 0x8000000000000000;
  }
  else if ((uint)(uVar5 >> 0x34) < 0x7ff) {
    if (uVar5 == 0) {
      uVar3 = 0;
      uVar2 = 0;
    }
    else {
      uVar1 = 0x3f;
      if (uVar5 != 0) {
        for (; uVar5 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      uVar3 = uVar5 << ((byte)(uVar1 ^ 0x3f) & 0x3f) | 0x8000000000000000;
      param_2 = (undefined4)uVar1;
      uVar2 = 0x3c01 - ((short)(uVar1 ^ 0x3f) + 0x75U & 0x7f) |
              (ushort)(uVar5 >> ((byte)uVar1 & 0x3f)) ^ 1;
    }
  }
  else {
    uVar3 = uVar3 << 0xb | 0x8000000000000000;
    uVar2 = 0x7fff;
  }
  iVar4 = movmskpd(param_2,in_XMM1);
  *param_1 = uVar3;
  *(ushort *)(param_1 + 1) = uVar2 | (ushort)(iVar4 << 0xf);
  return;
}

