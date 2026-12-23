
void FUN_140082c30(longlong param_1)

{
  ushort uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  if ((ulonglong)*(ushort *)(param_1 + 0x60) == 0) {
    uVar3 = 0xffffffffffffffff;
  }
  else {
    uVar2 = (ulonglong)*(ushort *)(param_1 + 0x60) + 1;
    uVar3 = 0;
    do {
      uVar1 = *(ushort *)(*(longlong *)(param_1 + 8) + -4 + uVar2 * 2);
      uVar4 = (ulonglong)(short)uVar1;
      if (((-1 < (longlong)uVar4) && (uVar1 < 0x3f)) &&
         ((*(ushort *)(*(longlong *)(*(longlong *)(param_1 + 0x18) + 8) + 0x12 + uVar4 * 0x18) &
          0x20) == 0)) {
        uVar3 = uVar3 | 1L << (uVar4 & 0x3f);
      }
      uVar2 = uVar2 - 1;
    } while (1 < uVar2);
    uVar3 = ~uVar3;
  }
  *(ulonglong *)(param_1 + 0x68) = uVar3;
  return;
}

