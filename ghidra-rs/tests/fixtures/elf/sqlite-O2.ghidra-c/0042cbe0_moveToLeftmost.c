
undefined8 moveToLeftmost(long param_1)

{
  char cVar1;
  ushort uVar2;
  uint uVar3;
  long lVar4;
  undefined8 uVar5;
  
  while( true ) {
    lVar4 = *(long *)(param_1 + 0x88);
    if (*(char *)(lVar4 + 8) != '\0') {
      return 0;
    }
    cVar1 = *(char *)(param_1 + 0x54);
    if ('\x12' < cVar1) break;
    uVar5 = *(undefined8 *)(param_1 + 0x20);
    uVar2 = *(ushort *)(*(long *)(lVar4 + 0x60) + (ulong)((uint)*(ushort *)(param_1 + 0x56) * 2));
    uVar3 = *(uint *)(*(long *)(lVar4 + 0x50) +
                     (ulong)((uVar2 << 8 | uVar2 >> 8) & *(ushort *)(lVar4 + 0x1a)));
    *(byte *)(param_1 + 1) = *(byte *)(param_1 + 1) & 0xf9;
    *(undefined2 *)(param_1 + 0x46) = 0;
    *(ushort *)(param_1 + 0x58 + (long)cVar1 * 2) = *(ushort *)(param_1 + 0x56);
    *(long *)(param_1 + 0x90 + (long)cVar1 * 8) = lVar4;
    *(undefined2 *)(param_1 + 0x56) = 0;
    *(char *)(param_1 + 0x54) = cVar1 + '\x01';
    uVar5 = getAndInitPage(uVar5,uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 |
                                 uVar3 << 0x18,param_1 + 0x88,param_1,*(undefined1 *)(param_1 + 2));
    if ((int)uVar5 != 0) {
      return uVar5;
    }
  }
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11454,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
  return 0xb;
}

