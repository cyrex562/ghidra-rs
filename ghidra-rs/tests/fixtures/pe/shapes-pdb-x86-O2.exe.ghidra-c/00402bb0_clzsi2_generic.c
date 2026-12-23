
int __cdecl clzsi2_generic(int param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar3 = (uint)param_1 >> 0x10;
  uVar4 = uVar3;
  if (uVar3 == 0) {
    uVar4 = param_1;
  }
  uVar1 = (uint)(uVar3 == 0) * 0x10;
  uVar2 = uVar1 | 8;
  uVar3 = uVar4 >> 8;
  if (uVar4 >> 8 == 0) {
    uVar2 = uVar1 + 0x10;
    uVar3 = uVar4;
  }
  uVar1 = uVar2 - 4;
  uVar4 = uVar3 >> 4;
  if (uVar3 >> 4 == 0) {
    uVar1 = uVar2;
    uVar4 = uVar3;
  }
  uVar2 = uVar1 - 2;
  uVar3 = uVar4 >> 2;
  if (uVar4 >> 2 == 0) {
    uVar2 = uVar1;
    uVar3 = uVar4;
  }
  uVar1 = uVar3 >> 1;
  uVar4 = uVar1;
  if (uVar1 == 0) {
    uVar4 = uVar3;
  }
  return (uVar2 - (uVar1 != 0)) - uVar4;
}

