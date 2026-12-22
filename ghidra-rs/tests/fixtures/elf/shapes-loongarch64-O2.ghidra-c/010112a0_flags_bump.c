
ulong flags_bump(int *param_1)

{
  ulong uVar1;
  ulong uVar2;
  
  uVar1 = (long)*param_1 + 0x10U & 0xfff0;
  uVar2 = (long)*param_1 & 0xfffffffffffff000;
  uVar2 = (ulong)(64000 < uVar1) * (uVar2 | uVar1 >> 8 & 0xfffffffffffffffe) |
          (ulong)(64000 >= uVar1) * (uVar2 | uVar1 >> 8);
  *param_1 = (int)uVar2;
  return (uVar2 & 0xfff0) >> 4;
}

