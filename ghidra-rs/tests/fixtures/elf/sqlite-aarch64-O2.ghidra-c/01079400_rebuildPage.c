
undefined8 rebuildPage(long param_1,int param_2,int param_3,long param_4)

{
  long lVar1;
  ushort *src;
  ushort *puVar2;
  uint uVar3;
  long lVar4;
  undefined1 uVar5;
  uint uVar6;
  undefined4 uVar7;
  uint uVar8;
  ushort *src_00;
  ulong len;
  ulong uVar9;
  long lVar10;
  ushort *puVar11;
  ushort *dest;
  long lVar12;
  ushort *puVar13;
  ushort *puVar14;
  long lVar15;
  
  lVar4 = *(long *)(param_4 + 0x50);
  puVar13 = *(ushort **)(param_4 + 0x60);
  lVar1 = lVar4 + (ulong)*(byte *)(param_4 + 9);
  uVar6 = *(uint *)(*(long **)(param_4 + 0x48) + 7);
  lVar10 = *(long *)(**(long **)(param_4 + 0x48) + 0x110);
  uVar8 = (uint)(*(ushort *)(lVar1 + 5) >> 8) | (*(ushort *)(lVar1 + 5) & 0xff00ff) << 8;
  uVar3 = 0;
  if (uVar8 <= uVar6) {
    uVar3 = uVar8;
  }
  src = (ushort *)(lVar4 + (ulong)uVar3);
  memcpyFast((____u8)(lVar10 + (ulong)uVar3),(____const_u8)src,(ulong)(uVar6 - uVar3));
  if (param_2 < *(int *)(param_1 + 0x50)) {
    uVar9 = 0;
  }
  else if (param_2 < *(int *)(param_1 + 0x54)) {
    uVar9 = 1;
  }
  else if (param_2 < *(int *)(param_1 + 0x58)) {
    uVar9 = 2;
  }
  else if (param_2 < *(int *)(param_1 + 0x5c)) {
    uVar9 = 3;
  }
  else if (param_2 < *(int *)(param_1 + 0x60)) {
    uVar9 = 4;
  }
  else {
    uVar9 = 5;
    if (*(int *)(param_1 + 100) <= param_2) {
      uVar9 = 6;
    }
  }
  puVar2 = (ushort *)(lVar4 + (int)uVar6);
  lVar12 = (long)param_2;
  dest = puVar2;
  do {
    puVar11 = *(ushort **)(param_1 + 0x20 + uVar9 * 8);
    puVar14 = puVar13;
    do {
      src_00 = *(ushort **)(*(long *)(param_1 + 0x10) + lVar12 * 8);
      len = (ulong)*(ushort *)(*(long *)(param_1 + 0x18) + lVar12 * 2);
      if (src_00 < src || puVar2 <= src_00) {
        if ((src_00 < puVar11) && (puVar11 < (ushort *)((long)src_00 + len))) {
          uVar7 = 0x11bff;
          goto LAB_01079664;
        }
      }
      else {
        if (puVar2 < (ushort *)((long)src_00 + len)) {
          uVar7 = 0x11bfa;
          goto LAB_01079664;
        }
        src_00 = (ushort *)((long)src_00 + (lVar10 - lVar4));
      }
      dest = (ushort *)((long)dest - len);
      lVar15 = (long)dest - lVar4;
      puVar13 = puVar14 + 1;
      *puVar14 = (ushort)((ulong)lVar15 >> 8) & 0xff | (ushort)(((uint)lVar15 & 0xff00ff) << 8);
      if (dest < puVar13) {
        uVar7 = 0x11c05;
LAB_01079664:
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar7,&DAT_01004379);
        return 0xb;
      }
      memmoveFast((____u8)dest,(____u8)src_00,len);
      lVar12 = lVar12 + 1;
      if (param_3 + param_2 <= lVar12) {
        *(short *)(param_4 + 0x18) = (short)param_3;
        *(undefined1 *)(param_4 + 0xc) = 0;
        *(undefined2 *)(lVar1 + 1) = 0;
        *(undefined1 *)(lVar1 + 3) = *(undefined1 *)(param_4 + 0x19);
        uVar5 = *(undefined1 *)(param_4 + 0x18);
        *(char *)(lVar1 + 5) = (char)((ulong)lVar15 >> 8);
        *(char *)(lVar1 + 6) = (char)lVar15;
        *(undefined1 *)(lVar1 + 4) = uVar5;
        *(undefined1 *)(lVar1 + 7) = 0;
        return 0;
      }
      puVar14 = puVar13;
    } while (lVar12 < ((int *)(param_1 + 0x50))[uVar9]);
    uVar9 = (ulong)((int)uVar9 + 1);
  } while( true );
}

