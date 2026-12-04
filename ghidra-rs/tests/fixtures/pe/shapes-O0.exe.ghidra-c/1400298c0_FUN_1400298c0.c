
longlong FUN_1400298c0(longlong param_1,ulonglong param_2)

{
  ushort uVar1;
  longlong lVar2;
  uint uVar3;
  
  uVar1 = *(ushort *)(param_1 + 6 + (longlong)*(int *)(param_1 + 0x3c));
  uVar3 = (uint)uVar1;
  if (uVar1 != 0) {
    lVar2 = param_1 + *(int *)(param_1 + 0x3c);
    lVar2 = (ulonglong)*(ushort *)(lVar2 + 0x14) + lVar2 + 0x18;
    do {
      if ((*(uint *)(lVar2 + 0xc) <= param_2) &&
         (param_2 < *(uint *)(lVar2 + 0xc) + *(int *)(lVar2 + 8))) {
        return lVar2;
      }
      lVar2 = lVar2 + 0x28;
      uVar3 = uVar3 - 1;
    } while (uVar3 != 0);
  }
  return 0;
}

