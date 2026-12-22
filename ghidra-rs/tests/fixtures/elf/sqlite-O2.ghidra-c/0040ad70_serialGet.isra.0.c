
void serialGet_isra_0(ulong *param_1,int param_2,ulong *param_3)

{
  ulong uVar1;
  ulong uVar2;
  ulong uVar3;
  undefined2 uVar4;
  
  uVar3 = *param_1;
  uVar4 = 4;
  uVar1 = uVar3 >> 0x38 | (uVar3 & 0xff000000000000) >> 0x28 | (uVar3 & 0xff0000000000) >> 0x18 |
          (uVar3 & 0xff00000000) >> 8 | (uVar3 & 0xff000000) << 8 | (uVar3 & 0xff0000) << 0x18;
  uVar2 = (uVar3 & 0xff00) << 0x28;
  uVar3 = uVar1 | uVar2 | uVar3 << 0x38;
  *param_3 = uVar3;
  if ((param_2 == 6) || (uVar4 = 8, (~uVar3 & 0x7ff0000000000000) != 0)) {
    *(undefined2 *)(param_3 + 1) = uVar4;
    return;
  }
  *(ushort *)(param_3 + 1) = (-(ushort)(uVar1 == 0 && (uVar2 & 0xfffffffffffff) == 0) & 7) + 1;
  return;
}

