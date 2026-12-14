
ulong flags_bump(uint *param_1)

{
  uint uVar1;
  ulong uVar2;
  uint uVar3;
  
  gp = &__global_pointer_;
  uVar1 = *param_1;
  uVar3 = uVar1 & 0xffff000f;
  uVar2 = (long)(int)uVar1 + 0x10U & 0xfff0;
  if (64000 < uVar2) {
    uVar3 = uVar1 & 0xffff000e;
  }
  *param_1 = (uint)uVar2 | uVar3;
  return uVar2 >> 4;
}

