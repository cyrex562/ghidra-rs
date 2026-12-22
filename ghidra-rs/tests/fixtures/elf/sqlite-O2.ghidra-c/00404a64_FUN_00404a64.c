
bool FUN_00404a64(byte *param_1)

{
  long lVar1;
  byte bVar2;
  bool bVar3;
  
  for (; bVar2 = *param_1, (byte)(bVar2 + 0x54) < 2; param_1 = *(byte **)(param_1 + 0x10)) {
  }
  if (bVar2 == 0xaf) {
    bVar2 = param_1[2];
  }
  if (bVar2 < 0x9b) {
    bVar3 = false;
    if (bVar2 < 0x98) {
      return bVar2 != 0x74;
    }
  }
  else {
    bVar3 = true;
    if (((bVar2 == 0xa6) && ((param_1[6] & 0x10) == 0)) && (*(long *)(param_1 + 0x40) != 0)) {
      bVar3 = false;
      if ((-1 < *(short *)(param_1 + 0x30)) &&
         (lVar1 = *(long *)(*(long *)(param_1 + 0x40) + 8), lVar1 != 0)) {
        bVar3 = (*(byte *)(lVar1 + 8 + (long)*(short *)(param_1 + 0x30) * 0x10) & 0xf) == 0;
      }
    }
  }
  return bVar3;
}

