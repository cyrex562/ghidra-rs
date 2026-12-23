
int __cdecl clzsi2_generic(int param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar2 = (uint)param_1 >> 0x10;
  uVar3 = uVar2;
  if (uVar2 == 0) {
    uVar3 = param_1;
  }
  uVar2 = (uint)(uVar2 == 0) * 0x10;
  uVar4 = uVar3 >> 8;
  uVar1 = uVar2 | 8;
  if (uVar3 >> 8 == 0) {
    uVar4 = uVar3;
    uVar1 = uVar2 + 0x10;
  }
  uVar2 = uVar4 >> 4;
  uVar3 = uVar1 - 4;
  if (uVar4 >> 4 == 0) {
    uVar2 = uVar4;
    uVar3 = uVar1;
  }
  uVar4 = uVar2 >> 2;
  uVar1 = uVar3 - 2;
  if (uVar2 >> 2 == 0) {
    uVar4 = uVar2;
    uVar1 = uVar3;
  }
  uVar2 = uVar4 >> 1;
  uVar3 = uVar2;
  if (uVar2 == 0) {
    uVar3 = uVar4;
  }
  return (uVar1 - (uVar2 != 0)) - uVar3;
}

