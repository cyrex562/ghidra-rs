
int __cdecl __ffssi2(int param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  
  if (param_1 == 0) {
    return 0;
  }
  bVar5 = (short)param_1 == 0;
  uVar2 = (uint)param_1 >> 0x10;
  if (!bVar5) {
    uVar2 = param_1;
  }
  uVar4 = (uint)bVar5 * 0x10;
  uVar3 = uVar2 >> 8;
  uVar1 = uVar4 | 9;
  if ((char)uVar2 != '\0') {
    uVar3 = uVar2;
    uVar1 = uVar4 + 1;
  }
  uVar4 = uVar3 >> 4;
  uVar2 = uVar1 + 4;
  if ((uVar3 & 0xf) != 0) {
    uVar4 = uVar3;
    uVar2 = uVar1;
  }
  uVar3 = uVar4 >> 2;
  uVar1 = uVar2 + 2;
  if ((uVar4 & 3) != 0) {
    uVar3 = uVar4;
    uVar1 = uVar2;
  }
  return (uVar1 - (uVar3 | 0xfffffffe)) - (uint)((uVar3 >> (~uVar3 & 1) & 1) != 0);
}

