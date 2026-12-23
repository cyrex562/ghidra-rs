
int __cdecl flags_bump(flags *param_1)

{
  flags fVar1;
  uint uVar2;
  uint uVar3;
  
  fVar1 = *param_1;
  uVar3 = (int)fVar1 + 0x10U & 0xfff0;
  uVar2 = (uint)fVar1 & 0xffff000e;
  if (uVar3 < 0xfa01) {
    uVar2 = (uint)fVar1 & 0xffff000f;
  }
  *param_1 = (flags)(uVar2 | uVar3);
  return uVar3 >> 4;
}

