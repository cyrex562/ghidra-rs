
int flags_bump(flags *f)

{
  uint uVar1;
  flags fVar2;
  uint uVar3;
  
  fVar2 = *f;
  uVar1 = (int)fVar2 + 0x10U & 0xfff0;
  uVar3 = (uint)fVar2 & 0xffff000e;
  if (uVar1 < 0xfa01) {
    uVar3 = (uint)fVar2 & 0xffff000f;
  }
  *f = (flags)(uVar1 | uVar3);
  return uVar1 >> 4;
}

