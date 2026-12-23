
bool sqlite3ExprCanBeNull(byte *param_1)

{
  byte bVar1;
  bool bVar2;
  long lVar3;
  uint uVar4;
  
  while( true ) {
    bVar1 = *param_1;
    if (1 < bVar1 - 0xac) break;
    param_1 = *(byte **)(param_1 + 0x10);
  }
  if (bVar1 == 0xaf) {
    bVar1 = param_1[2];
  }
  uVar4 = (uint)bVar1;
  bVar2 = false;
  if ((2 < uVar4 - 0x98) && (uVar4 != 0x74)) {
    if ((uVar4 == 0xa6) && (((param_1[6] >> 4 & 1) == 0 && (*(long *)(param_1 + 0x40) != 0)))) {
      if ((long)*(short *)(param_1 + 0x30) < 0) {
        return false;
      }
      lVar3 = *(long *)(*(long *)(param_1 + 0x40) + 8);
      bVar2 = false;
      if (lVar3 != 0) {
        return (*(byte *)(lVar3 + (long)*(short *)(param_1 + 0x30) * 0x10 + 8) & 0xf) == 0;
      }
    }
    else {
      bVar2 = true;
    }
  }
  return bVar2;
}

