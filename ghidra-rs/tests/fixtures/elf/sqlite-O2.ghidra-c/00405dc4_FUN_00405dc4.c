
ulong FUN_00405dc4(byte *param_1)

{
  byte bVar1;
  short sVar2;
  long lVar3;
  uint uVar4;
  ulong uVar5;
  
  while( true ) {
    for (; (*(ushort *)(param_1 + 5) & 0x210) != 0; param_1 = *(byte **)(param_1 + 0x10)) {
    }
    bVar1 = *param_1;
    if (bVar1 == 0xaf) {
      bVar1 = param_1[2];
    }
    uVar4 = (uint)bVar1;
    if ((uVar4 - 0xa6 & 0xfffffffd) == 0) break;
    if (uVar4 == 0x89) {
      param_1 = *(byte **)(*(long *)(*(long *)(param_1 + 0x20) + 0x20) + 8);
    }
    else {
      if (uVar4 == 0x24) {
        uVar5 = sqlite3AffinityType(*(undefined8 *)(param_1 + 8),0);
        return uVar5;
      }
      if (uVar4 == 0xb1) {
        param_1 = *(byte **)(*(long *)(*(long *)(*(long *)(param_1 + 0x10) + 0x20) + 0x20) +
                             (long)*(short *)(param_1 + 0x30) * 0x18 + 8);
      }
      else {
        if (uVar4 != 0xb0) goto LAB_00405dee;
        param_1 = *(byte **)(*(long *)(param_1 + 0x20) + 8);
      }
    }
  }
  lVar3 = *(long *)(param_1 + 0x40);
  if (lVar3 != 0) {
    sVar2 = *(short *)(param_1 + 0x30);
    if (sVar2 < 0) {
      return 0x44;
    }
    if (sVar2 < *(short *)(lVar3 + 0x36)) {
      return (ulong)*(byte *)((long)sVar2 * 0x10 + *(long *)(lVar3 + 8) + 9);
    }
    return 0x44;
  }
LAB_00405dee:
  return (ulong)param_1[1];
}

