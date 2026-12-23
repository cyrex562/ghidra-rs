
undefined8 sqlite3ReadSchema(long *param_1)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  undefined8 uVar4;
  long lVar5;
  long lVar6;
  ulong uVar7;
  
  lVar6 = *param_1;
  if (*(char *)(lVar6 + 0xc5) == '\0') {
    uVar2 = *(uint *)(lVar6 + 0x2c);
    lVar5 = *(long *)(*(long *)(lVar6 + 0x20) + 0x18);
    *(undefined1 *)(lVar6 + 0x60) = *(undefined1 *)(lVar5 + 0x71);
    if (((*(byte *)(lVar5 + 0x72) & 1) == 0) &&
       (uVar4 = sqlite3InitOne(lVar6,0,param_1 + 1,0), (int)uVar4 != 0)) {
LAB_01081a24:
      *(int *)(param_1 + 3) = (int)uVar4;
      *(int *)(param_1 + 6) = (int)param_1[6] + 1;
      return uVar4;
    }
    uVar3 = *(uint *)(lVar6 + 0x28);
    if (1 < (int)uVar3) {
      lVar5 = (ulong)uVar3 * 0x20 + -8;
      uVar7 = (ulong)uVar3;
      do {
        if (((*(ushort *)(*(long *)(*(long *)(lVar6 + 0x20) + lVar5) + 0x72) & 1) == 0) &&
           (uVar4 = sqlite3InitOne(lVar6,(int)uVar7 + -1,param_1 + 1,0), (int)uVar4 != 0))
        goto LAB_01081a24;
        lVar5 = lVar5 + -0x20;
        bVar1 = 2 < uVar7;
        uVar7 = uVar7 - 1;
      } while (bVar1);
    }
    if ((uVar2 & 1) == 0) {
      *(uint *)(lVar6 + 0x2c) = *(uint *)(lVar6 + 0x2c) & 0xfffffffe;
    }
    if (*(char *)(lVar6 + 0x6b) != '\0') {
      *(uint *)(lVar6 + 0x2c) = *(uint *)(lVar6 + 0x2c) | 0x10;
      return 0;
    }
  }
  return 0;
}

