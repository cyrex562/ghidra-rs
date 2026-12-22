
undefined8 sqlite3Init(long param_1,undefined8 param_2)

{
  uint uVar1;
  undefined8 uVar2;
  long lVar3;
  int iVar4;
  
  uVar1 = *(uint *)(param_1 + 0x2c);
  lVar3 = *(long *)(*(long *)(param_1 + 0x20) + 0x18);
  *(undefined1 *)(param_1 + 0x60) = *(undefined1 *)(lVar3 + 0x71);
  if (((*(byte *)(lVar3 + 0x72) & 1) == 0) &&
     (uVar2 = sqlite3InitOne(param_1,0,param_2,0), (int)uVar2 != 0)) {
    return uVar2;
  }
  iVar4 = *(int *)(param_1 + 0x28) + -1;
  lVar3 = ((long)*(int *)(param_1 + 0x28) + -1) * 0x20;
  if (0 < iVar4) {
    do {
      if (((*(byte *)(*(long *)(*(long *)(param_1 + 0x20) + 0x18 + lVar3) + 0x72) & 1) == 0) &&
         (uVar2 = sqlite3InitOne(param_1,iVar4,param_2,0), (int)uVar2 != 0)) {
        return uVar2;
      }
      lVar3 = lVar3 + -0x20;
      iVar4 = iVar4 + -1;
    } while (iVar4 != 0);
  }
  if ((uVar1 & 1) == 0) {
    *(uint *)(param_1 + 0x2c) = *(uint *)(param_1 + 0x2c) & 0xfffffffe;
  }
  return 0;
}

