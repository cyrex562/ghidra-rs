
int __cdecl __clzdi2(long64 param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  int iVar3;
  int iVar4;
  
  if (param_1._4_4_ == 0) {
    iVar4 = 0x40;
  }
  else {
    param_1 = (long64)param_1._4_4_;
    iVar4 = 0x20;
  }
  iVar3 = iVar4 + -0x10;
  uVar1 = (ulonglong)param_1 >> 0x10;
  if ((ulonglong)param_1 >> 0x10 == 0) {
    iVar3 = iVar4;
    uVar1 = param_1;
  }
  iVar4 = iVar3 + -8;
  uVar2 = uVar1 >> 8;
  if (uVar1 >> 8 == 0) {
    iVar4 = iVar3;
    uVar2 = uVar1;
  }
  iVar3 = iVar4 + -4;
  uVar1 = uVar2 >> 4;
  if (uVar2 >> 4 == 0) {
    iVar3 = iVar4;
    uVar1 = uVar2;
  }
  iVar4 = iVar3 + -2;
  uVar2 = uVar1 >> 2;
  if (uVar1 >> 2 == 0) {
    iVar4 = iVar3;
    uVar2 = uVar1;
  }
  uVar1 = uVar2 >> 1;
  iVar3 = (int)uVar1;
  if (uVar1 == 0) {
    iVar3 = (int)uVar2;
  }
  return (iVar4 - (uint)(uVar1 != 0)) - iVar3;
}

