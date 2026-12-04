
longlong FUN_1400273c0(longlong *param_1)

{
  longlong lVar1;
  longlong lVar2;
  
  lVar1 = *param_1;
  lVar2 = 0;
  if (lVar1 != 0 || (*(ushort *)(param_1 + 1) & 0x7fff) != 0) {
    if ((*(ushort *)(param_1 + 1) & 0x7fff) == 0x7fff) {
      lVar2 = lVar1 << 0x31;
    }
    else {
      lVar2 = lVar1 << 0x31;
    }
  }
  return lVar2;
}

