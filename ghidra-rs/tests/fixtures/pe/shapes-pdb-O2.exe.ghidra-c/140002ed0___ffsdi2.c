
int __cdecl __ffsdi2(long64 param_1)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  uint uVar4;
  ulonglong uVar5;
  bool bVar6;
  
  if (param_1 == 0) {
    return 0;
  }
  bVar6 = (int)param_1 == 0;
  uVar3 = (ulonglong)param_1 >> 0x20;
  if (!bVar6) {
    uVar3 = param_1;
  }
  uVar1 = (uint)bVar6 * 0x20;
  uVar5 = uVar3 >> 0x10;
  uVar4 = uVar1 | 0x11;
  if ((short)uVar3 != 0) {
    uVar5 = uVar3;
    uVar4 = uVar1 + 1;
  }
  uVar3 = uVar5 >> 8;
  uVar1 = uVar4 + 8;
  if ((char)uVar5 != '\0') {
    uVar3 = uVar5;
    uVar1 = uVar4;
  }
  uVar4 = uVar1 | 4;
  uVar5 = uVar3 >> 4;
  if ((uVar3 & 0xf) != 0) {
    uVar4 = uVar1;
    uVar5 = uVar3;
  }
  uVar1 = (uint)(uVar5 >> 2);
  uVar2 = uVar4 + 2;
  if ((uVar5 & 3) != 0) {
    uVar1 = (uint)uVar5;
    uVar2 = uVar4;
  }
  return ((uVar2 + (~uVar1 & 1)) - (uint)((uVar1 >> (~uVar1 & 1) & 1) != 0)) + 1;
}

