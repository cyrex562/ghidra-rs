
uint sqlite3ExprNeedsNoAffinityChange(byte *param_1,char param_2)

{
  uint uVar1;
  byte bVar2;
  
  if (param_2 == 'A') {
    return 1;
  }
  uVar1 = 0;
  bVar2 = *param_1;
  while ((byte)(bVar2 + 0x54) < 2) {
    param_1 = *(byte **)(param_1 + 0x10);
    uVar1 = uVar1 | bVar2 == 0xac;
    bVar2 = *param_1;
  }
  if (bVar2 == 0xaf) {
    bVar2 = param_1[2];
  }
  if (bVar2 == 0x99) {
    return uVar1 ^ 1;
  }
  if (bVar2 < 0x9a) {
    if (bVar2 == 0x74) {
      return (uVar1 ^ 1) & (uint)(param_2 == 'B');
    }
    if (bVar2 != 0x98) {
      return 0;
    }
  }
  else if (bVar2 != 0x9a) {
    if (bVar2 != 0xa6) {
      return 0;
    }
    if (param_2 < 'C') {
      return 0;
    }
    return (uint)(int)*(short *)(param_1 + 0x30) >> 0x1f;
  }
  return (uint)('B' < param_2);
}

