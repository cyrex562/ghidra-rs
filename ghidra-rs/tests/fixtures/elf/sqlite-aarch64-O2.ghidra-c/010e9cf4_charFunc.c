
void charFunc(long *param_1,uint param_2,long *param_3)

{
  bool bVar1;
  uint uVar2;
  ushort uVar3;
  undefined1 auVar4 [16];
  int iVar5;
  long lVar6;
  uint *puVar7;
  ulong *puVar8;
  ulong uVar9;
  ulong uVar10;
  ulong uVar11;
  uint *puVar12;
  uint *puVar13;
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  
  iVar5 = sqlite3_initialize();
  if ((iVar5 == 0) &&
     (puVar7 = (uint *)sqlite3Malloc((long)(int)(param_2 << 2 | 1)), puVar7 != (uint *)0x0)) {
    puVar12 = puVar7;
    if (0 < (int)param_2) {
      uVar11 = (ulong)param_2;
      puVar13 = puVar7;
      do {
        puVar8 = (ulong *)*param_3;
        uVar3 = (ushort)puVar8[1];
        if ((uVar3 & 0x24) == 0) {
          if ((uVar3 >> 3 & 1) != 0) {
            auVar15._0_8_ = *puVar8;
            auVar15._8_8_ = 0;
            uVar9 = doubleToInt64(auVar15);
            goto LAB_010e9df0;
          }
          if ((uVar3 & 0x12) == 0) {
            puVar12 = (uint *)((long)puVar13 + 1);
            *(byte *)puVar13 = 0;
            goto LAB_010e9dac;
          }
          uVar10 = 0;
          if (puVar8[2] != 0) {
            uVar9 = memIntValue();
            goto LAB_010e9df0;
          }
LAB_010e9da8:
          puVar12 = (uint *)((long)puVar13 + 1);
          *(byte *)puVar13 = (byte)uVar10;
        }
        else {
          uVar9 = *puVar8;
LAB_010e9df0:
          if (uVar9 >> 0x10 < 0x11) {
            uVar2 = (uint)uVar9 & 0x1fffff;
            uVar10 = (ulong)uVar2;
            if (uVar2 < 0x80) goto LAB_010e9da8;
            if (uVar2 < 0x800) {
              *(byte *)puVar13 = (byte)((uint)uVar9 >> 6) | 0xc0;
              puVar12 = (uint *)((long)puVar13 + 2);
              *(byte *)((long)puVar13 + 1) = (byte)uVar9 & 0x3f | 0x80;
            }
            else {
              if (uVar2 >> 0x10 == 0) goto LAB_010e9e00;
              auVar14._8_8_ = uVar9;
              auVar14._0_8_ = uVar9;
              auVar4._8_8_ = 0xfffffffffffffff4;
              auVar4._0_8_ = 0xffffffffffffffee;
              auVar16 = NEON_ushl(auVar14,ZEXT816(0xfffffffffffffffa),8);
              auVar15 = NEON_ushl(auVar14,auVar4,8);
              uVar9 = CONCAT26(auVar16._8_2_,
                               CONCAT24(auVar16._0_2_,CONCAT22(auVar15._8_2_,auVar15._0_2_))) &
                      0x3f003f003f00ff;
              *puVar13 = CONCAT13((char)(uVar9 >> 0x30),
                                  CONCAT12((char)(uVar9 >> 0x20),
                                           CONCAT11((char)(uVar9 >> 0x10),(char)uVar9))) |
                         0x808080f0;
              puVar12 = puVar13 + 1;
            }
          }
          else {
            uVar10 = 0xfffd;
LAB_010e9e00:
            puVar12 = (uint *)((long)puVar13 + 3);
            *(byte *)puVar13 = (byte)(uVar10 >> 0xc) | 0xe0;
            *(byte *)((long)puVar13 + 1) = (byte)((uint)uVar10 >> 6) & 0x3f | 0x80;
            *(byte *)((long)puVar13 + 2) = (byte)uVar10 & 0x3f | 0x80;
          }
        }
LAB_010e9dac:
        uVar11 = uVar11 - 1;
        param_3 = param_3 + 1;
        puVar13 = puVar12;
      } while (uVar11 != 0);
    }
    if ((ulong)((long)puVar12 - (long)puVar7) >> 0x1f == 0) {
      setResultStrOrError(param_1,puVar7,(long)puVar12 - (long)puVar7,1,sqlite3_free);
      return;
    }
    if (sqlite3Config != 0) {
      iVar5 = (*DAT_01118580)(puVar7);
      sqlite3Stat = sqlite3Stat - iVar5;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar7);
    lVar6 = *param_1;
    *(undefined4 *)((long)param_1 + 0x24) = 0x12;
    if (*(long *)(lVar6 + 0x28) == 0) {
      bVar1 = false;
    }
    else {
      bVar1 = *(int *)(*(long *)(lVar6 + 0x28) + 0x88) < 0x16;
    }
    if (((*(ushort *)(lVar6 + 8) & 0x2400) != 0) || (*(int *)(lVar6 + 0x20) != 0)) {
      vdbeMemClear(lVar6);
    }
    *(undefined8 *)(lVar6 + 0x30) = 0;
    *(char **)(lVar6 + 0x10) = "string or blob too big";
    *(undefined4 *)(lVar6 + 0xc) = 0x16;
    *(undefined2 *)(lVar6 + 8) = 0xa02;
    *(undefined1 *)(lVar6 + 10) = 1;
    if (((bVar1) && (*(long *)(lVar6 + 0x28) != 0)) &&
       (lVar6 = *(long *)(*(long *)(lVar6 + 0x28) + 0x158), lVar6 != 0)) {
      *(undefined4 *)(lVar6 + 0x18) = 0x12;
      *(int *)(lVar6 + 0x30) = *(int *)(lVar6 + 0x30) + 1;
    }
  }
  else {
    lVar6 = *param_1;
    if ((*(ushort *)(lVar6 + 8) & 0x2400) == 0) {
      *(undefined2 *)(lVar6 + 8) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull();
      lVar6 = *param_1;
    }
    lVar6 = *(long *)(lVar6 + 0x28);
    *(undefined4 *)((long)param_1 + 0x24) = 7;
    if ((*(char *)(lVar6 + 99) == '\0') && (*(char *)(lVar6 + 100) == '\0')) {
      *(undefined1 *)(lVar6 + 99) = 1;
      if (0 < *(int *)(lVar6 + 0xdc)) {
        *(undefined4 *)(lVar6 + 400) = 1;
      }
      *(undefined2 *)(lVar6 + 0x19c) = 0;
      *(int *)(lVar6 + 0x198) = *(int *)(lVar6 + 0x198) + 1;
      if (*(long *)(lVar6 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(lVar6 + 0x158) + 0x18) = 7;
      }
    }
  }
  return;
}

