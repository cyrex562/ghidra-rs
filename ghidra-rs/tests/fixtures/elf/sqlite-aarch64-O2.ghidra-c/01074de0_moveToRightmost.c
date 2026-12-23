
undefined8 moveToRightmost(long param_1)

{
  long lVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  undefined1 uVar7;
  undefined2 uVar8;
  char cVar9;
  undefined8 uVar10;
  long lVar11;
  long lVar12;
  
  while( true ) {
    lVar11 = *(long *)(param_1 + 0x88);
    if (*(char *)(lVar11 + 8) != '\0') {
      *(short *)(param_1 + 0x56) = *(short *)(lVar11 + 0x18) + -1;
      return 0;
    }
    cVar9 = *(char *)(param_1 + 0x54);
    lVar12 = (long)cVar9;
    uVar8 = *(undefined2 *)(lVar11 + 0x18);
    lVar1 = *(long *)(lVar11 + 0x50) + (ulong)*(byte *)(lVar11 + 9);
    bVar2 = *(byte *)(lVar1 + 8);
    bVar3 = *(byte *)(lVar1 + 9);
    bVar4 = *(byte *)(lVar1 + 10);
    bVar5 = *(byte *)(lVar1 + 0xb);
    *(undefined2 *)(param_1 + 0x56) = uVar8;
    if (0x12 < lVar12) break;
    bVar6 = *(byte *)(param_1 + 1);
    *(undefined2 *)(param_1 + 0x46) = 0;
    *(undefined2 *)(param_1 + 0x58 + lVar12 * 2) = uVar8;
    uVar10 = *(undefined8 *)(param_1 + 0x20);
    uVar7 = *(undefined1 *)(param_1 + 2);
    *(long *)(param_1 + 0x90 + lVar12 * 8) = lVar11;
    *(byte *)(param_1 + 1) = bVar6 & 0xf9;
    *(undefined2 *)(param_1 + 0x56) = 0;
    *(char *)(param_1 + 0x54) = cVar9 + '\x01';
    uVar10 = getAndInitPage(uVar10,(uint)bVar2 << 0x18 | (uint)bVar3 << 0x10 | (uint)bVar4 << 8 |
                                   (uint)bVar5,param_1 + 0x88,param_1,uVar7);
    if ((int)uVar10 != 0) {
      return uVar10;
    }
  }
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11454,&DAT_01004379);
  return 0xb;
}

