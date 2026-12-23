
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
  uVar4 = (uint)param_1 >> 0x10;
  if (!bVar5) {
    uVar4 = param_1;
  }
  uVar2 = (uint)bVar5 * 0x10;
  uVar3 = uVar2 | 9;
  uVar1 = uVar4 >> 8;
  if ((char)uVar4 != '\0') {
    uVar3 = uVar2 + 1;
    uVar1 = uVar4;
  }
  uVar2 = uVar3 + 4;
  uVar4 = uVar1 >> 4;
  if ((uVar1 & 0xf) != 0) {
    uVar2 = uVar3;
    uVar4 = uVar1;
  }
  uVar3 = uVar2 + 2;
  uVar1 = uVar4 >> 2;
  if ((uVar4 & 3) != 0) {
    uVar3 = uVar2;
    uVar1 = uVar4;
  }
  return (uVar3 - (uVar1 | 0xfffffffe)) - (uint)((uVar1 >> (~uVar1 & 1) & 1) != 0);
}

