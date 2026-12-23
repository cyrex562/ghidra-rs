
undefined8 moveToLeftmost(long param_1)

{
  undefined1 *puVar1;
  uint uVar2;
  byte bVar3;
  undefined1 uVar4;
  ushort uVar5;
  char cVar6;
  undefined8 uVar7;
  long lVar8;
  long lVar9;
  
  while( true ) {
    lVar8 = *(long *)(param_1 + 0x88);
    if (*(char *)(lVar8 + 8) != '\0') {
      return 0;
    }
    cVar6 = *(char *)(param_1 + 0x54);
    lVar9 = (long)cVar6;
    if (0x12 < lVar9) break;
    uVar5 = *(ushort *)(param_1 + 0x56);
    bVar3 = *(byte *)(param_1 + 1);
    puVar1 = (undefined1 *)(*(long *)(lVar8 + 0x60) + (ulong)uVar5 * 2);
    uVar7 = *(undefined8 *)(param_1 + 0x20);
    uVar4 = *(undefined1 *)(param_1 + 2);
    uVar2 = *(uint *)(*(long *)(lVar8 + 0x50) +
                     (ulong)(CONCAT11(*puVar1,puVar1[1]) & *(ushort *)(lVar8 + 0x1a)));
    *(long *)(param_1 + 0x90 + lVar9 * 8) = lVar8;
    *(undefined2 *)(param_1 + 0x46) = 0;
    uVar2 = (uVar2 & 0xff00ff00) >> 8 | (uVar2 & 0xff00ff) << 8;
    *(byte *)(param_1 + 1) = bVar3 & 0xf9;
    *(ushort *)(param_1 + 0x58 + lVar9 * 2) = uVar5;
    *(undefined2 *)(param_1 + 0x56) = 0;
    *(char *)(param_1 + 0x54) = cVar6 + '\x01';
    uVar7 = getAndInitPage(uVar7,uVar2 >> 0x10 | uVar2 << 0x10,param_1 + 0x88,param_1,uVar4);
    if ((int)uVar7 != 0) {
      return uVar7;
    }
  }
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11454,&DAT_01004379);
  return 0xb;
}

