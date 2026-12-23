
undefined8 sqlite3Init(long param_1,undefined8 param_2)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  undefined8 uVar4;
  long lVar5;
  ulong uVar6;
  
  uVar2 = *(uint *)(param_1 + 0x2c);
  lVar5 = *(long *)(*(long *)(param_1 + 0x20) + 0x18);
  *(undefined1 *)(param_1 + 0x60) = *(undefined1 *)(lVar5 + 0x71);
  if (((*(byte *)(lVar5 + 0x72) & 1) != 0) ||
     (uVar4 = sqlite3InitOne(param_1,0,param_2,0), (int)uVar4 == 0)) {
    uVar3 = *(uint *)(param_1 + 0x28);
    if (1 < (int)uVar3) {
      lVar5 = (ulong)uVar3 * 0x20 + -8;
      uVar6 = (ulong)uVar3;
      do {
        if (((*(ushort *)(*(long *)(*(long *)(param_1 + 0x20) + lVar5) + 0x72) & 1) == 0) &&
           (uVar4 = sqlite3InitOne(param_1,(int)uVar6 + -1,param_2,0), (int)uVar4 != 0)) {
          return uVar4;
        }
        lVar5 = lVar5 + -0x20;
        bVar1 = 2 < uVar6;
        uVar6 = uVar6 - 1;
      } while (bVar1);
    }
    uVar4 = 0;
    if ((uVar2 & 1) == 0) {
      *(uint *)(param_1 + 0x2c) = *(uint *)(param_1 + 0x2c) & 0xfffffffe;
    }
  }
  return uVar4;
}

