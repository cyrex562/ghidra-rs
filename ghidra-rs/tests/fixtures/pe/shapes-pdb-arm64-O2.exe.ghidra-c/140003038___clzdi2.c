
int __clzdi2(long64 param_1)

{
  int iVar1;
  ulonglong uVar2;
  int iVar3;
  
  uVar2 = (ulonglong)param_1 >> 0x20;
  if (uVar2 != 0) {
    param_1 = uVar2;
  }
  iVar3 = 0x40;
  if (uVar2 != 0) {
    iVar3 = 0x20;
  }
  if ((ulonglong)param_1 >> 0x10 != 0) {
    iVar3 = iVar3 + -0x10;
    param_1 = (ulonglong)param_1 >> 0x10;
  }
  if ((ulonglong)param_1 >> 8 != 0) {
    iVar3 = iVar3 + -8;
    param_1 = (ulonglong)param_1 >> 8;
  }
  if ((ulonglong)param_1 >> 4 != 0) {
    iVar3 = iVar3 + -4;
    param_1 = (ulonglong)param_1 >> 4;
  }
  if ((ulonglong)param_1 >> 2 != 0) {
    iVar3 = iVar3 + -2;
    param_1 = (ulonglong)param_1 >> 2;
  }
  uVar2 = (ulonglong)param_1 >> 1;
  iVar1 = (int)uVar2;
  if (uVar2 == 0) {
    iVar1 = (int)param_1;
  }
  return (iVar3 - (uint)(uVar2 != 0)) - iVar1;
}

