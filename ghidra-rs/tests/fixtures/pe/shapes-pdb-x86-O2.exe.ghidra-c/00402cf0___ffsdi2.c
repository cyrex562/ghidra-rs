
int __cdecl __ffsdi2(long64 param_1)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  int iVar5;
  int iVar6;
  
  if (param_1 == 0) {
    iVar5 = 0;
  }
  else {
    iVar5 = 1;
    uVar3 = CONCAT44((int)param_1,param_1._4_4_);
    if ((int)param_1 == 0) {
      iVar5 = 0x21;
      uVar3 = param_1;
    }
    iVar6 = iVar5 + 0x10;
    uVar4 = CONCAT44((uint)uVar3 << 0x10 | (uint)(uVar3 >> 0x30),(uint)uVar3 >> 0x10);
    if ((short)(uVar3 >> 0x20) != 0) {
      iVar6 = iVar5;
      uVar4 = uVar3;
    }
    iVar5 = iVar6 + 8;
    uVar3 = CONCAT44((uint)uVar4 << 0x18 | (uint)(uVar4 >> 0x28),(uint)uVar4 >> 8);
    if ((char)(uVar4 >> 0x20) != '\0') {
      iVar5 = iVar6;
      uVar3 = uVar4;
    }
    iVar6 = iVar5 + 4;
    uVar4 = CONCAT44((uint)uVar3 << 0x1c | (uint)(uVar3 >> 0x24),(uint)uVar3 >> 4);
    if ((uVar3 & 0xf00000000) != 0) {
      iVar6 = iVar5;
      uVar4 = uVar3;
    }
    uVar1 = (uint)(uVar4 >> 0x20);
    iVar5 = iVar6 + 2;
    uVar2 = (int)uVar4 << 0x1e | uVar1 >> 2;
    if ((uVar4 & 0x300000000) != 0) {
      iVar5 = iVar6;
      uVar2 = uVar1;
    }
    iVar5 = ((iVar5 + (~uVar2 & 1)) - (uint)((uVar2 >> (~uVar2 & 1) & 1) != 0)) + 1;
  }
  return iVar5;
}

