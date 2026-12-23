
bool FUN_14007eb90(byte *param_1)

{
  longlong lVar1;
  byte bVar2;
  bool bVar3;
  
  for (; bVar2 = *param_1, bVar2 - 0xac < 2; param_1 = *(byte **)(param_1 + 0x10)) {
  }
  if (bVar2 == 0xaf) {
    bVar2 = param_1[2];
  }
  if ((bVar2 - 0x98 < 3) || (bVar2 == 0x74)) {
    return false;
  }
  if (bVar2 != 0xa6) {
    return true;
  }
  bVar3 = true;
  if (((param_1[6] & 0x10) == 0) && (*(longlong *)(param_1 + 0x40) != 0)) {
    if ((longlong)*(short *)(param_1 + 0x30) < 0) {
      return false;
    }
    lVar1 = *(longlong *)(*(longlong *)(param_1 + 0x40) + 8);
    bVar3 = false;
    if (lVar1 != 0) {
      bVar3 = (*(byte *)(lVar1 + 8 + (longlong)*(short *)(param_1 + 0x30) * 0x18) & 0xf) == 0;
    }
  }
  return bVar3;
}

