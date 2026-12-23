
/* WARNING: Unknown calling convention */

int flags_bump(flags *f)

{
  flags fVar1;
  uint uVar2;
  uint uVar3;
  
  fVar1 = *f;
  uVar3 = (int)fVar1 + 0x10U & 0xfff0;
  uVar2 = (uint)fVar1 & 0xffff000e;
  if (uVar3 < 0xfa01) {
    uVar2 = (uint)fVar1 & 0xffff000f;
  }
  *f = (flags)(uVar2 | uVar3);
  return uVar3 >> 4;
}

