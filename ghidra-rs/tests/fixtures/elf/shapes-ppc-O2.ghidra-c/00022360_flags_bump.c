
uint flags_bump(uint *param_1)

{
  uint uVar1;
  ulonglong uVar2;
  
  uVar1 = *param_1;
  uVar2 = (ulonglong)uVar1 + 0x10000;
  if ((uVar2 & 0xfff0000) < 0xfa00001) {
    uVar2 = CONCAT44(uVar1,uVar1) & 0xfffffffff000ffff | uVar2 & 0xfff0000;
  }
  else {
    uVar2 = (ulonglong)uVar1 & 0x70000000 | uVar2 & 0xfff0000 | (ulonglong)uVar1 & 0xffff;
  }
  *param_1 = (uint)uVar2;
  return (uint)(uVar2 >> 0x10) & 0xfff;
}

