
int __cdecl __ffsti2(ulong128 *param_1)

{
  ulonglong uVar1;
  int iVar2;
  ulonglong uVar3;
  uint uVar4;
  int iVar5;
  ulonglong uVar6;
  bool bVar7;
  
  uVar3 = (ulonglong)*param_1;
  uVar6 = *(ulonglong *)((longlong)param_1 + 8);
  if (uVar3 == 0 && uVar6 == 0) {
    return 0;
  }
  iVar5 = 1;
  uVar1 = uVar6;
  if (uVar3 == 0) {
    iVar5 = 0x41;
    uVar1 = 0;
    uVar3 = uVar6;
  }
  uVar6 = uVar1 << 0x20 | uVar3 >> 0x20;
  iVar2 = iVar5 + 0x20;
  if ((int)uVar3 != 0) {
    uVar6 = uVar3;
    iVar2 = iVar5;
  }
  uVar3 = uVar6 >> 0x10;
  iVar5 = iVar2 + 0x10;
  if ((short)uVar6 != 0) {
    uVar3 = uVar6;
    iVar5 = iVar2;
  }
  uVar6 = uVar3 >> 8;
  iVar2 = iVar5 + 8;
  if ((char)uVar3 != '\0') {
    uVar6 = uVar3;
    iVar2 = iVar5;
  }
  uVar3 = uVar6 >> 4;
  iVar5 = iVar2 + 4;
  if ((uVar6 & 0xf) != 0) {
    uVar3 = uVar6;
    iVar5 = iVar2;
  }
  bVar7 = (uVar3 & 3) != 0;
  uVar6 = uVar3 >> 2;
  if (bVar7) {
    uVar6 = uVar3;
  }
  iVar2 = iVar5 + 2;
  if (bVar7) {
    iVar2 = iVar5;
  }
  uVar4 = ~(uint)uVar6 & 1;
  return ((iVar2 + uVar4) - (uint)(((uint)uVar6 >> uVar4 & 1) != 0)) + 1;
}

