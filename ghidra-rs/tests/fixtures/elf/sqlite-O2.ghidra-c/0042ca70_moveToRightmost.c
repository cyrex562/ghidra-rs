
undefined8 moveToRightmost(long param_1)

{
  char cVar1;
  short sVar2;
  uint uVar3;
  long lVar4;
  undefined8 uVar5;
  
  while( true ) {
    lVar4 = *(long *)(param_1 + 0x88);
    sVar2 = *(short *)(lVar4 + 0x18);
    if (*(char *)(lVar4 + 8) != '\0') {
      *(short *)(param_1 + 0x56) = sVar2 + -1;
      return 0;
    }
    uVar3 = *(uint *)(*(long *)(lVar4 + 0x50) + 8 + (ulong)*(byte *)(lVar4 + 9));
    cVar1 = *(char *)(param_1 + 0x54);
    *(short *)(param_1 + 0x56) = sVar2;
    if ('\x12' < cVar1) break;
    *(byte *)(param_1 + 1) = *(byte *)(param_1 + 1) & 0xf9;
    uVar5 = *(undefined8 *)(param_1 + 0x20);
    *(undefined2 *)(param_1 + 0x46) = 0;
    *(short *)(param_1 + 0x58 + (long)cVar1 * 2) = sVar2;
    *(long *)(param_1 + 0x90 + (long)cVar1 * 8) = lVar4;
    *(undefined2 *)(param_1 + 0x56) = 0;
    *(char *)(param_1 + 0x54) = cVar1 + '\x01';
    uVar5 = getAndInitPage(uVar5,uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 |
                                 uVar3 << 0x18,param_1 + 0x88,param_1);
    if ((int)uVar5 != 0) {
      return uVar5;
    }
  }
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11454,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
  return 0xb;
}

