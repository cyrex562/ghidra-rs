
void FUN_140027430(ulonglong *param_1,uint param_2)

{
  ushort uVar1;
  int iVar2;
  uint uVar3;
  ulonglong uVar4;
  undefined1 in_XMM1 [16];
  
  uVar3 = in_XMM1._0_4_ & 0x7fffffff;
  if (uVar3 - 0x800000 < 0x7f000000) {
    uVar1 = (ushort)(uVar3 >> 0x17) + 0x3f80;
    uVar4 = ((ulonglong)uVar3 | 0xffffffffff800000) << 0x28;
  }
  else if (uVar3 < 0x7f800000) {
    if (uVar3 == 0) {
      uVar4 = 0;
      uVar1 = 0;
    }
    else {
      param_2 = 0x1f;
      if (uVar3 != 0) {
        for (; uVar3 >> param_2 == 0; param_2 = param_2 - 1) {
        }
      }
      uVar4 = (ulonglong)uVar3 << ((byte)(param_2 ^ 0x1f) & 0x3f | 0x20) | 0x8000000000000000;
      uVar1 = 0x3f81 - ((short)(param_2 ^ 0x1f) + 0x38U & 0x3f) |
              (ushort)(uVar3 >> ((byte)param_2 & 0x1f)) ^ 1;
    }
  }
  else {
    uVar4 = ((ulonglong)uVar3 | 0xffffffffff800000) << 0x28;
    uVar1 = 0x7fff;
  }
  iVar2 = movmskps(param_2,in_XMM1);
  *param_1 = uVar4;
  *(ushort *)(param_1 + 1) = uVar1 | (ushort)(iVar2 << 0xf);
  return;
}

