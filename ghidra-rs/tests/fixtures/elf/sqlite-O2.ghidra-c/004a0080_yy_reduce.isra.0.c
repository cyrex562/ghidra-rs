
undefined2
yy_reduce_isra_0(long *param_1,uint param_2,undefined8 param_3,undefined8 param_4,long *param_5)

{
  byte bVar1;
  ushort uVar2;
  undefined2 uVar3;
  short sVar4;
  undefined4 uVar5;
  long lVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  int iVar9;
  undefined4 uVar10;
  long *plVar11;
  int *piVar12;
  int *piVar13;
  undefined1 (*pauVar14) [16];
  long lVar15;
  undefined8 *puVar16;
  undefined8 uVar17;
  undefined8 *puVar18;
  undefined8 uVar19;
  long lVar20;
  long lVar21;
  undefined2 *puVar22;
  byte *pbVar23;
  undefined1 *puVar24;
  long lVar25;
  undefined8 uVar26;
  undefined8 uVar27;
  int *piVar28;
  undefined1 *puVar29;
  char cVar30;
  uint uVar31;
  char *pcVar32;
  int iVar33;
  byte *pbVar34;
  long lVar35;
  int iVar36;
  ulong uVar37;
  byte *pbVar38;
  undefined4 *puVar39;
  undefined1 uVar40;
  long in_FS_OFFSET;
  undefined1 auVar41 [16];
  undefined8 local_98;
  undefined1 local_78 [16];
  undefined1 auStack_68 [16];
  undefined8 local_58;
  undefined4 local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar6 = *param_1;
  switch(param_2) {
  case 0:
    *(undefined1 *)((long)param_5 + 0x10b) = 1;
    break;
  case 1:
    *(undefined1 *)((long)param_5 + 0x10b) = 2;
    break;
  case 2:
    sqlite3FinishCoding(param_5);
    break;
  case 3:
    lVar21 = *param_5;
    iVar9 = *(int *)(lVar6 + -0x10);
    iVar36 = sqlite3AuthCheck(param_5,0x16,"BEGIN",0,0);
    if (iVar36 == 0) {
      plVar11 = (long *)param_5[2];
      if (plVar11 == (long *)0x0) {
        if ((param_5[0x14] == 0) && ((*(byte *)(*param_5 + 0x5c) & 8) == 0)) {
          *(undefined1 *)((long)param_5 + 0x23) = 1;
        }
        plVar11 = (long *)sqlite3VdbeCreate(param_5);
        if (plVar11 == (long *)0x0) break;
      }
      if ((iVar9 != 7) && (0 < *(int *)(lVar21 + 0x28))) {
        uVar37 = 0;
        do {
          lVar20 = *(long *)(*(long *)(lVar21 + 0x20) + 8 + uVar37 * 0x20);
          if ((lVar20 == 0) || (cVar30 = '\0', (*(byte *)(*(long *)(lVar20 + 8) + 0x28) & 1) == 0))
          {
            cVar30 = (iVar9 == 9) + '\x01';
          }
          sqlite3VdbeAddOp3(plVar11,2,uVar37 & 0xffffffff,cVar30,0);
          local_98._0_1_ = (byte)uVar37;
          uVar31 = 1 << ((byte)local_98 & 0x1f);
          *(uint *)(plVar11 + 0x1a) = *(uint *)(plVar11 + 0x1a) | uVar31;
          if ((uVar37 != 1) &&
             (*(char *)(*(long *)(*(long *)(*plVar11 + 0x20) + 8 + uVar37 * 0x20) + 0x11) != '\0'))
          {
            *(uint *)((long)plVar11 + 0xd4) = *(uint *)((long)plVar11 + 0xd4) | uVar31;
          }
          uVar37 = uVar37 + 1;
        } while ((int)uVar37 < *(int *)(lVar21 + 0x28));
      }
      iVar9 = (int)plVar11[0x13];
      lVar21 = (long)iVar9;
      if (iVar9 < *(int *)((long)plVar11 + 0x9c)) {
        *(int *)(plVar11 + 0x13) = iVar9 + 1;
        lVar20 = plVar11[0x12];
        *(undefined8 *)(lVar20 + lVar21 * 0x18) = 1;
        *(undefined8 *)(lVar20 + 8 + lVar21 * 0x18) = 0;
        *(undefined8 *)(lVar20 + 0x10 + lVar21 * 0x18) = 0;
      }
      else {
        growOp3(plVar11,1,0,0,0);
      }
    }
    break;
  case 4:
    *(undefined4 *)(lVar6 + 0x20) = 7;
    break;
  case 5:
  case 6:
  case 7:
  case 0x59:
  case 0x5b:
  case 0x101:
  case 0x140:
    *(uint *)(lVar6 + 8) = (uint)*(ushort *)(lVar6 + 2);
    break;
  case 8:
  case 9:
    sVar4 = *(short *)(lVar6 + -0x16);
    pcVar32 = "COMMIT";
    if (sVar4 == 0xc) {
      pcVar32 = "ROLLBACK";
    }
    iVar9 = sqlite3AuthCheck(param_5,0x16,pcVar32,0,0);
    if (iVar9 == 0) {
      lVar21 = param_5[2];
      if (lVar21 == 0) {
        if ((param_5[0x14] == 0) && ((*(byte *)(*param_5 + 0x5c) & 8) == 0)) {
          *(undefined1 *)((long)param_5 + 0x23) = 1;
        }
        lVar21 = sqlite3VdbeCreate(param_5);
        if (lVar21 == 0) break;
      }
      sqlite3VdbeAddOp3(lVar21,1,1,sVar4 == 0xc,0);
    }
    break;
  case 10:
    sqlite3Savepoint(param_5,0,lVar6 + 8);
    break;
  case 0xb:
    sqlite3Savepoint(param_5,1,lVar6 + 8);
    break;
  case 0xc:
    sqlite3Savepoint(param_5,2,lVar6 + 8);
    break;
  case 0xd:
    sqlite3StartTable(param_5,lVar6 + -0x10,lVar6 + 8,*(undefined4 *)(lVar6 + -0x58),0,0,
                      *(undefined4 *)(lVar6 + -0x28));
    break;
  case 0xe:
    lVar21 = *param_5;
    *(char *)((long)param_5 + 0x24) = *(char *)((long)param_5 + 0x24) + '\x01';
    *(undefined2 *)(lVar21 + 0x19c) = 0;
    piVar28 = (int *)(lVar21 + 0x198);
    *piVar28 = *piVar28 + 1;
    break;
  case 0xf:
  case 0x12:
  case 0x2f:
  case 0x31:
  case 0x3e:
  case 0x48:
  case 0x51:
  case 0x62:
  case 0xf1:
    *(undefined4 *)(lVar6 + 0x20) = 0;
    break;
  case 0x10:
    *(undefined4 *)(lVar6 + -0x28) = 1;
    break;
  case 0x11:
    *(uint *)(lVar6 + 8) = (uint)(*(char *)(*param_5 + 0xc5) == '\0');
    break;
  case 0x13:
    sqlite3EndTable(param_5,lVar6 + -0x28,lVar6 + -0x10,*(undefined4 *)(lVar6 + 8),0);
    break;
  case 0x14:
    sqlite3EndTable(param_5,0,0,0,*(undefined8 *)(lVar6 + 8));
    if (*(long *)(lVar6 + 8) != 0) {
      clearSelect(*param_5,*(long *)(lVar6 + 8),1);
    }
    break;
  case 0x15:
    *(undefined4 *)(lVar6 + 0x20) = 0;
    break;
  case 0x16:
    *(uint *)(lVar6 + -0x28) = *(uint *)(lVar6 + -0x28) | *(uint *)(lVar6 + 8);
    break;
  case 0x17:
    pbVar23 = *(byte **)(lVar6 + 8);
    if ((*(int *)(lVar6 + 0x10) == 5) && (pbVar23 != (byte *)0x0)) {
      pbVar38 = (byte *)0x4b7611;
      pbVar34 = pbVar23;
      do {
        if ((*pbVar34 == 0) || (sqlite3UpperToLower[*pbVar34] != sqlite3UpperToLower[*pbVar38])) {
          if (sqlite3UpperToLower[*pbVar34] != sqlite3UpperToLower[*pbVar38]) goto LAB_004a30c4;
          break;
        }
        pbVar34 = pbVar34 + 1;
        pbVar38 = pbVar38 + 1;
      } while (pbVar34 != pbVar23 + 5);
      *(undefined4 *)(lVar6 + -0x10) = 0x280;
    }
    else {
LAB_004a30c4:
      *(undefined4 *)(lVar6 + -0x10) = 0;
      sqlite3ErrorMsg(param_5,"unknown table option: %.*s",*(int *)(lVar6 + 0x10),pbVar23);
    }
    break;
  case 0x18:
    pbVar23 = *(byte **)(lVar6 + 8);
    if ((*(int *)(lVar6 + 0x10) == 6) && (pbVar23 != (byte *)0x0)) {
      pcVar32 = "strict";
      pbVar34 = pbVar23;
      do {
        if ((*pbVar34 == 0) ||
           (sqlite3UpperToLower[*pbVar34] != sqlite3UpperToLower[(byte)*pcVar32])) {
          if (sqlite3UpperToLower[*pbVar34] != sqlite3UpperToLower[(byte)*pcVar32])
          goto LAB_004a30f9;
          break;
        }
        pbVar34 = pbVar34 + 1;
        pcVar32 = pcVar32 + 1;
      } while (pbVar34 != pbVar23 + 6);
      uVar10 = 0x10000;
    }
    else {
LAB_004a30f9:
      sqlite3ErrorMsg(param_5,"unknown table option: %.*s",*(int *)(lVar6 + 0x10),pbVar23);
      uVar10 = 0;
    }
    *(undefined4 *)(lVar6 + 8) = uVar10;
    break;
  case 0x19:
    sqlite3AddColumn(param_5,*(undefined8 *)(lVar6 + -0x10),*(undefined8 *)(lVar6 + -8),
                     *(undefined8 *)(lVar6 + 8),*(undefined8 *)(lVar6 + 0x10));
    break;
  case 0x1a:
  case 0x41:
  case 0x68:
    *(undefined4 *)(lVar6 + 0x28) = 0;
    *(undefined8 *)(lVar6 + 0x20) = 0;
    break;
  case 0x1b:
    *(int *)(lVar6 + -0x38) =
         (*(int *)(lVar6 + 0x10) + (int)*(undefined8 *)(lVar6 + 8)) -
         (int)*(undefined8 *)(lVar6 + -0x40);
    break;
  case 0x1c:
    *(int *)(lVar6 + -0x68) =
         (*(int *)(lVar6 + 0x10) + (int)*(undefined8 *)(lVar6 + 8)) -
         (int)*(undefined8 *)(lVar6 + -0x70);
    break;
  case 0x1d:
    *(int *)(lVar6 + -8) =
         ((int)*(undefined8 *)(lVar6 + 8) - (int)*(undefined8 *)(lVar6 + -0x10)) +
         *(int *)(lVar6 + 0x10);
    break;
  case 0x1e:
    *(undefined8 *)(lVar6 + 0x20) = param_3;
    break;
  case 0x1f:
    *(undefined8 *)(lVar6 + 0x20) = param_3;
    *(undefined8 *)(lVar6 + 0x28) = param_4;
    break;
  case 0x20:
  case 0x43:
    lVar21 = *(long *)(lVar6 + 0x10);
    param_5[0xc] = *(long *)(lVar6 + 8);
    param_5[0xd] = lVar21;
    break;
  case 0x21:
    sqlite3AddDefaultValue
              (param_5,*(undefined8 *)(lVar6 + 8),*(long *)(lVar6 + -0x10),
               (ulong)*(uint *)(lVar6 + -8) + *(long *)(lVar6 + -0x10));
    break;
  case 0x22:
    sqlite3AddDefaultValue
              (param_5,*(undefined8 *)(lVar6 + -0x10),*(long *)(lVar6 + -0x28) + 1,
               *(undefined8 *)(lVar6 + 8));
    break;
  case 0x23:
    sqlite3AddDefaultValue
              (param_5,*(undefined8 *)(lVar6 + 8),*(undefined8 *)(lVar6 + -0x28),
               (ulong)*(uint *)(lVar6 + -8) + *(long *)(lVar6 + -0x10));
    break;
  case 0x24:
    uVar19 = sqlite3PExpr(param_5,0xac,*(undefined8 *)(lVar6 + 8),0);
    sqlite3AddDefaultValue
              (param_5,uVar19,*(undefined8 *)(lVar6 + -0x28),
               (ulong)*(uint *)(lVar6 + -8) + *(long *)(lVar6 + -0x10));
    break;
  case 0x25:
    lVar21 = tokenExpr(param_5,0x74,*(undefined8 *)(lVar6 + 8),*(undefined8 *)(lVar6 + 0x10));
    if (lVar21 != 0) {
      sqlite3ExprIdToTrueFalse(lVar21);
    }
    sqlite3AddDefaultValue
              (param_5,lVar21,*(long *)(lVar6 + 8),
               (ulong)*(uint *)(lVar6 + 0x10) + *(long *)(lVar6 + 8));
    break;
  case 0x26:
    lVar21 = param_5[0x27];
    if (lVar21 != 0) {
      sVar4 = *(short *)(lVar21 + 0x36);
      if (0 < sVar4) {
        lVar20 = ((long)sVar4 + -1) * 0x10 + *(long *)(lVar21 + 8);
        *(byte *)(lVar20 + 8) = *(byte *)(lVar20 + 8) & 0xf0 | *(byte *)(lVar6 + 8) & 0xf;
        *(uint *)(lVar21 + 0x30) = *(uint *)(lVar21 + 0x30) | 0x800;
        if (((*(byte *)(lVar20 + 0xe) & 8) != 0) && (lVar21 = *(long *)(lVar21 + 0x10), lVar21 != 0)
           ) {
          do {
            if ((int)**(short **)(lVar21 + 8) == sVar4 + -1) {
              *(byte *)(lVar21 + 99) = *(byte *)(lVar21 + 99) | 8;
            }
            lVar21 = *(long *)(lVar21 + 0x28);
          } while (lVar21 != 0);
        }
      }
    }
    break;
  case 0x27:
    sqlite3AddPrimaryKey
              (param_5,0,*(undefined4 *)(lVar6 + -0x10),*(undefined4 *)(lVar6 + 8),
               *(undefined4 *)(lVar6 + -0x28));
    break;
  case 0x28:
    sqlite3CreateIndex(param_5,0,0,0,0,*(undefined4 *)(lVar6 + 8),0,0,0,0,1);
    break;
  case 0x29:
    sqlite3AddCheckConstraint
              (param_5,*(undefined8 *)(lVar6 + -0x10),*(undefined8 *)(lVar6 + -0x28),
               *(undefined8 *)(lVar6 + 8));
    break;
  case 0x2a:
    sqlite3CreateForeignKey
              (param_5,0,lVar6 + -0x28,*(undefined8 *)(lVar6 + -0x10),*(undefined4 *)(lVar6 + 8));
    break;
  case 0x2b:
    lVar21 = param_5[0x27];
    if (((lVar21 != 0) && (*(char *)(lVar21 + 0x3f) == '\0')) && (*(long *)(lVar21 + 0x48) != 0)) {
      *(char *)(*(long *)(lVar21 + 0x48) + 0x2c) = (char)*(undefined4 *)(lVar6 + 8);
    }
    break;
  case 0x2c:
    lVar21 = param_5[0x27];
    if ((lVar21 != 0) && (*(byte *)((long)param_5 + 0x10c) < 2)) {
      sVar4 = *(short *)(lVar21 + 0x36);
      lVar20 = *param_5;
      lVar25 = sqlite3DbStrNDup(lVar20,*(undefined8 *)(lVar6 + 8),*(undefined4 *)(lVar6 + 0x10));
      lVar35 = lVar25;
      sqlite3Dequote();
      if (lVar35 != 0) {
        lVar35 = sqlite3LocateCollSeq(param_5,lVar35);
        if (lVar35 != 0) {
          uVar31 = (int)sVar4 - 1;
          lVar15 = (long)(int)uVar31 * 0x10;
          sqlite3ColumnSetColl(lVar20,*(long *)(lVar21 + 8) + lVar15,lVar25);
          lVar35 = *(long *)(lVar21 + 0x10);
          if (lVar35 != 0) {
            uVar37 = (ulong)uVar31;
            do {
              if ((int)**(short **)(lVar35 + 8) == (int)uVar37) {
                puVar18 = *(undefined8 **)(lVar35 + 0x40);
                puVar16 = (undefined8 *)(*(long *)(lVar21 + 8) + lVar15);
                auVar41 = sqlite3ColumnColl_isra_0(*puVar16,*(undefined2 *)((long)puVar16 + 0xe));
                lVar35 = auVar41._8_8_;
                *puVar18 = auVar41._0_8_;
              }
              lVar35 = *(long *)(lVar35 + 0x28);
            } while (lVar35 != 0);
          }
        }
        sqlite3DbFreeNN(lVar20,lVar25);
      }
    }
    break;
  case 0x2d:
    sqlite3AddGenerated(param_5,*(undefined8 *)(lVar6 + -0x10),0);
    break;
  case 0x2e:
    sqlite3AddGenerated(param_5,*(undefined8 *)(lVar6 + -0x28),lVar6 + 8);
    break;
  case 0x30:
    *(undefined4 *)(lVar6 + 8) = 1;
    break;
  case 0x32:
    *(uint *)(lVar6 + -0x10) =
         ~*(uint *)(lVar6 + 0xc) & *(uint *)(lVar6 + -0x10) | *(uint *)(lVar6 + 8);
    break;
  case 0x33:
    *(undefined8 *)(lVar6 + -0x10) = 0;
    break;
  case 0x34:
    *(undefined8 *)(lVar6 + -0x28) = 0;
    break;
  case 0x35:
    *(undefined4 *)(lVar6 + -0x24) = 0xff;
    *(undefined4 *)(lVar6 + -0x28) = *(undefined4 *)(lVar6 + 8);
    break;
  case 0x36:
    *(undefined4 *)(lVar6 + -0x24) = 0xff00;
    *(int *)(lVar6 + -0x28) = *(int *)(lVar6 + 8) << 8;
    break;
  case 0x37:
    *(undefined4 *)(lVar6 + -0x10) = 8;
    break;
  case 0x38:
    *(undefined4 *)(lVar6 + -0x10) = 9;
    break;
  case 0x39:
    *(undefined4 *)(lVar6 + 8) = 10;
    break;
  case 0x3a:
    *(undefined4 *)(lVar6 + 8) = 7;
    break;
  case 0x3b:
  case 0x40:
    *(undefined4 *)(lVar6 + -0x10) = 0;
    break;
  case 0x3c:
    *(undefined4 *)(lVar6 + -0x28) = 0;
    break;
  case 0x3d:
  case 0x4c:
  case 0xab:
    *(undefined4 *)(lVar6 + -0x10) = *(undefined4 *)(lVar6 + 8);
    break;
  case 0x3f:
  case 0x50:
  case 0xd5:
  case 0xd8:
  case 0xf2:
    *(undefined4 *)(lVar6 + -0x10) = 1;
    break;
  case 0x42:
    *(undefined4 *)(param_5 + 0xd) = 0;
    break;
  case 0x44:
    sqlite3AddPrimaryKey
              (param_5,*(undefined8 *)(lVar6 + -0x40),*(undefined4 *)(lVar6 + 8),
               *(undefined4 *)(lVar6 + -0x28),0);
    break;
  case 0x45:
    sqlite3CreateIndex(param_5,0,0,0,*(undefined8 *)(lVar6 + -0x28),*(undefined4 *)(lVar6 + 8),0,0,0
                       ,0,1);
    break;
  case 0x46:
    sqlite3AddCheckConstraint
              (param_5,*(undefined8 *)(lVar6 + -0x28),*(undefined8 *)(lVar6 + -0x40),
               *(undefined8 *)(lVar6 + -0x10));
    break;
  case 0x47:
    sqlite3CreateForeignKey
              (param_5,*(undefined8 *)(lVar6 + -0x88),lVar6 + -0x40,*(undefined8 *)(lVar6 + -0x28),
               *(undefined4 *)(lVar6 + -0x10));
    lVar21 = param_5[0x27];
    if (((lVar21 != 0) && (*(char *)(lVar21 + 0x3f) == '\0')) && (*(long *)(lVar21 + 0x48) != 0)) {
      *(char *)(*(long *)(lVar21 + 0x48) + 0x2c) = (char)*(undefined4 *)(lVar6 + 8);
    }
    break;
  case 0x49:
  case 0x4b:
    *(undefined4 *)(lVar6 + 0x20) = 0xb;
    break;
  case 0x4a:
    *(undefined4 *)(lVar6 + -0x28) = *(undefined4 *)(lVar6 + 8);
    break;
  case 0x4d:
    *(undefined4 *)(lVar6 + 8) = 4;
    break;
  case 0x4e:
  case 0xac:
    *(undefined4 *)(lVar6 + 8) = 5;
    break;
  case 0x4f:
    sqlite3DropTable(param_5,*(undefined8 *)(lVar6 + 8),0,*(undefined4 *)(lVar6 + -0x10));
    break;
  case 0x52:
    sqlite3CreateView(param_5,lVar6 + -0xb8,lVar6 + -0x58,lVar6 + -0x40,
                      *(undefined8 *)(lVar6 + -0x28),*(undefined8 *)(lVar6 + 8),
                      *(undefined4 *)(lVar6 + -0xa0),*(undefined4 *)(lVar6 + -0x70));
    break;
  case 0x53:
    sqlite3DropTable(param_5,*(undefined8 *)(lVar6 + 8),1,*(undefined4 *)(lVar6 + -0x10));
    break;
  case 0x54:
    local_78._1_15_ = SUB1615((undefined1  [16])0x0,1);
    local_78[0] = 9;
    local_58 = 0;
    auStack_68 = (undefined1  [16])0x0;
    sqlite3Select(param_5,*(undefined8 *)(lVar6 + 8),local_78);
    if (*(long *)(lVar6 + 8) != 0) {
      clearSelect(*param_5,*(long *)(lVar6 + 8),1);
    }
    break;
  case 0x55:
    lVar21 = *(long *)(lVar6 + 8);
    if (lVar21 == 0) {
      if (*(long *)(lVar6 + -0x10) != 0) {
        sqlite3WithDelete_part_0(*param_5);
      }
    }
    else {
      *(long *)(lVar21 + 0x68) = *(long *)(lVar6 + -0x10);
      if (*(long *)(lVar21 + 0x50) != 0) {
        parserDoubleLinkSelect_part_0(param_5,lVar21);
      }
    }
    *(long *)(lVar6 + -0x28) = lVar21;
    break;
  case 0x56:
    lVar21 = *(long *)(lVar6 + 8);
    if (lVar21 == 0) {
      if (*(long *)(lVar6 + -0x10) != 0) {
        sqlite3WithDelete_part_0(*param_5);
      }
    }
    else {
      *(long *)(lVar21 + 0x68) = *(long *)(lVar6 + -0x10);
      if (*(long *)(lVar21 + 0x50) != 0) {
        parserDoubleLinkSelect_part_0(param_5,lVar21);
      }
    }
    *(long *)(lVar6 + -0x40) = lVar21;
    break;
  case 0x57:
    lVar21 = *(long *)(lVar6 + 8);
    if ((lVar21 != 0) && (*(long *)(lVar21 + 0x50) != 0)) {
      parserDoubleLinkSelect_part_0(param_5,lVar21);
    }
    *(long *)(lVar6 + 8) = lVar21;
    break;
  case 0x58:
    puVar24 = *(undefined1 **)(lVar6 + 8);
    lVar21 = *(long *)(lVar6 + -0x28);
    if (puVar24 == (undefined1 *)0x0) {
LAB_004a3229:
      if (lVar21 != 0) {
        clearSelect(*param_5,lVar21,1);
      }
      puVar24 = (undefined1 *)0x0;
    }
    else {
      if (*(long *)(puVar24 + 0x50) != 0) {
        local_78._8_4_ = 0;
        parserDoubleLinkSelect_part_0(param_5,puVar24);
        uVar19 = sqlite3SrcListAppendFromTerm(param_5,0,0,0,local_78,puVar24,0,0);
        puVar24 = (undefined1 *)sqlite3SelectNew(param_5,0,uVar19,0,0,0,0,0,0);
        if (puVar24 == (undefined1 *)0x0) goto LAB_004a3229;
      }
      iVar9 = *(int *)(lVar6 + -0x10);
      *(long *)(puVar24 + 0x50) = lVar21;
      *puVar24 = (char)iVar9;
      if (lVar21 != 0) {
        *(uint *)(lVar21 + 4) = *(uint *)(lVar21 + 4) & 0xfffffbff;
      }
      *(uint *)(puVar24 + 4) = *(uint *)(puVar24 + 4) & 0xfffffbff;
      if (iVar9 != 0x86) {
        *(undefined1 *)((long)param_5 + 0x22) = 1;
      }
    }
    *(undefined1 **)(lVar6 + -0x28) = puVar24;
    break;
  case 0x5a:
    *(undefined4 *)(lVar6 + -0x10) = 0x86;
    break;
  case 0x5c:
    uVar19 = sqlite3SelectNew(param_5,*(undefined8 *)(lVar6 + -0x88),*(undefined8 *)(lVar6 + -0x70),
                              *(undefined8 *)(lVar6 + -0x58),*(undefined8 *)(lVar6 + -0x40),
                              *(undefined8 *)(lVar6 + -0x28),*(undefined8 *)(lVar6 + -0x10),
                              *(undefined4 *)(lVar6 + -0xa0),*(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0xb8) = uVar19;
    break;
  case 0x5d:
    lVar20 = sqlite3SelectNew(param_5,*(undefined8 *)(lVar6 + -0xa0),*(undefined8 *)(lVar6 + -0x88),
                              *(undefined8 *)(lVar6 + -0x70),*(undefined8 *)(lVar6 + -0x58),
                              *(undefined8 *)(lVar6 + -0x40),*(undefined8 *)(lVar6 + -0x10),
                              *(undefined4 *)(lVar6 + -0xb8),*(undefined8 *)(lVar6 + 8));
    *(long *)(lVar6 + -0xd0) = lVar20;
    lVar21 = *(long *)(lVar6 + -0x28);
    if (lVar20 == 0) {
      if (lVar21 != 0) {
        lVar20 = *param_5;
        do {
          lVar35 = *(long *)(lVar21 + 0x40);
          sqlite3WindowDelete(lVar20,lVar21);
          lVar21 = lVar35;
        } while (lVar35 != 0);
      }
    }
    else {
      *(long *)(lVar20 + 0x78) = lVar21;
    }
    break;
  case 0x5e:
    uVar19 = sqlite3SelectNew(param_5,*(undefined8 *)(lVar6 + -0x10),0,0,0,0,0,0x200,0);
    *(undefined8 *)(lVar6 + -0x40) = uVar19;
    break;
  case 0x5f:
    lVar21 = *(long *)(lVar6 + -0x58);
    puVar24 = (undefined1 *)
              sqlite3SelectNew(param_5,*(undefined8 *)(lVar6 + -0x10),0,0,0,0,0,0x600,0);
    if (lVar21 != 0) {
      *(uint *)(lVar21 + 4) = *(uint *)(lVar21 + 4) & 0xfffffbff;
    }
    if (puVar24 == (undefined1 *)0x0) {
      *(long *)(lVar6 + -0x58) = lVar21;
    }
    else {
      *puVar24 = 0x86;
      *(long *)(puVar24 + 0x50) = lVar21;
      *(undefined1 **)(lVar6 + -0x58) = puVar24;
    }
    break;
  case 0x60:
  case 0x79:
  case 0x89:
    *(undefined4 *)(lVar6 + 8) = 1;
    break;
  case 0x61:
    *(undefined4 *)(lVar6 + 8) = 2;
    break;
  case 99:
  case 0x84:
  case 0x8e:
  case 0xe5:
  case 0xe8:
  case 0xed:
    *(undefined8 *)(lVar6 + 0x20) = 0;
    break;
  case 100:
    piVar28 = (int *)sqlite3ExprListAppend
                               (param_5,*(undefined8 *)(lVar6 + -0x58),
                                *(undefined8 *)(lVar6 + -0x28));
    *(int **)(lVar6 + -0x58) = piVar28;
    if (*(int *)(lVar6 + 0x10) != 0) {
      if (piVar28 == (int *)0x0) break;
      sqlite3ExprListSetName_part_0(param_5,piVar28,lVar6 + 8,1);
      piVar28 = *(int **)(lVar6 + -0x58);
    }
    if ((piVar28 != (int *)0x0) &&
       (iVar9 = *piVar28, *(long *)(piVar28 + (long)iVar9 * 6 + -2) == 0)) {
      uVar19 = sqlite3DbSpanDup(*param_5,*(undefined8 *)(lVar6 + -0x40),
                                *(undefined8 *)(lVar6 + -0x10));
      *(undefined8 *)(piVar28 + (long)iVar9 * 6 + -2) = uVar19;
      lVar21 = (long)(iVar9 + -1) * 0x18;
      *(byte *)((long)piVar28 + lVar21 + 0x19) = *(byte *)((long)piVar28 + lVar21 + 0x19) & 0xfc | 1
      ;
    }
    break;
  case 0x65:
    local_78._0_12_ = ZEXT812(0);
    uVar19 = sqlite3ExprAlloc(*param_5,0xb3,local_78,0);
    uVar19 = sqlite3ExprListAppend(param_5,*(undefined8 *)(lVar6 + -0x28),uVar19);
    *(undefined8 *)(lVar6 + -0x28) = uVar19;
    break;
  case 0x66:
    uVar19 = sqlite3PExpr(param_5,0xb3,0,0);
    uVar26 = sqlite3ExprAlloc(*param_5,0x3b,lVar6 + -0x28,1);
    uVar19 = sqlite3PExpr(param_5,0x8c,uVar26,uVar19);
    uVar19 = sqlite3ExprListAppend(param_5,*(undefined8 *)(lVar6 + -0x58),uVar19);
    *(undefined8 *)(lVar6 + -0x58) = uVar19;
    break;
  case 0x67:
  case 0x72:
  case 0xfd:
  case 0xfe:
    *(undefined8 *)(lVar6 + -0x10) = *(undefined8 *)(lVar6 + 8);
    *(undefined8 *)(lVar6 + -8) = *(undefined8 *)(lVar6 + 0x10);
    break;
  case 0x69:
  case 0x6c:
    *(undefined8 *)(lVar6 + 0x20) = 0;
    break;
  case 0x6a:
    piVar28 = *(int **)(lVar6 + 8);
    *(int **)(lVar6 + -0x10) = piVar28;
    if (piVar28 != (int *)0x0) {
      iVar9 = *piVar28 + -1;
      if (0 < iVar9) {
        uVar37 = (ulong)(*piVar28 - 2);
        piVar12 = piVar28 + uVar37 * 0x1c + 0x11;
        do {
          piVar13 = piVar12 + -0x1c;
          *(char *)(piVar12 + uVar37 * -0x1c + (long)iVar9 * 0x1c) = (char)*piVar12;
          piVar12 = piVar13;
        } while (piVar13 != piVar28 + -0xb);
      }
      *(undefined1 *)(piVar28 + 0x11) = 0;
    }
    break;
  case 0x6b:
    piVar28 = *(int **)(lVar6 + -0x10);
    if ((piVar28 != (int *)0x0) && (0 < *piVar28)) {
      *(char *)(piVar28 + (long)(*piVar28 + -1) * 0x1c + 0x11) = (char)*(undefined4 *)(lVar6 + 8);
    }
    break;
  case 0x6d:
    uVar19 = sqlite3SrcListAppendFromTerm
                       (param_5,*(undefined8 *)(lVar6 + -0x88),lVar6 + -0x70,lVar6 + -0x58,
                        lVar6 + -0x40,0,*(undefined8 *)(lVar6 + -0x10),*(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x88) = uVar19;
    sqlite3SrcListIndexedBy(param_5,uVar19,lVar6 + -0x28);
    break;
  case 0x6e:
    piVar28 = (int *)sqlite3SrcListAppendFromTerm
                               (param_5,*(undefined8 *)(lVar6 + -0xb8),lVar6 + -0xa0,lVar6 + -0x88,
                                lVar6 + -0x28,0,*(undefined8 *)(lVar6 + -0x10),
                                *(undefined8 *)(lVar6 + 8));
    lVar21 = *(long *)(lVar6 + -0x58);
    *(int **)(lVar6 + -0xb8) = piVar28;
    if (piVar28 == (int *)0x0) {
      if (lVar21 != 0) {
        exprListDeleteNN(*param_5);
      }
    }
    else {
      iVar9 = *piVar28;
      pbVar23 = (byte *)((long)piVar28 + (long)(iVar9 + -1) * 0x70 + 0x45);
      *pbVar23 = *pbVar23 | 4;
      *(long *)(piVar28 + (long)(iVar9 + -1) * 0x1c + 0x1a) = lVar21;
    }
    break;
  case 0x6f:
    uVar19 = sqlite3SrcListAppendFromTerm
                       (param_5,*(undefined8 *)(lVar6 + -0x88),0,0,lVar6 + -0x28,
                        *(undefined8 *)(lVar6 + -0x58),*(undefined8 *)(lVar6 + -0x10),
                        *(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x88) = uVar19;
    break;
  case 0x70:
    if (((*(long *)(lVar6 + -0x88) == 0) && (*(int *)(lVar6 + -0x20) == 0)) &&
       ((*(long *)(lVar6 + -0x10) == 0 && (*(long *)(lVar6 + 8) == 0)))) {
      *(undefined8 *)(lVar6 + -0x88) = *(undefined8 *)(lVar6 + -0x58);
    }
    else {
      piVar28 = *(int **)(lVar6 + -0x58);
      iVar9 = *piVar28;
      if (iVar9 == 1) {
        uVar19 = *(undefined8 *)(lVar6 + -0x10);
        auVar41 = sqlite3SrcListAppendFromTerm
                            (param_5,*(long *)(lVar6 + -0x88),0,0,lVar6 + -0x28,0,uVar19,
                             *(undefined8 *)(lVar6 + 8));
        uVar26 = auVar41._8_8_;
        piVar28 = auVar41._0_8_;
        lVar21 = *(long *)(lVar6 + -0x58);
        *(int **)(lVar6 + -0x88) = piVar28;
        if (piVar28 != (int *)0x0) {
          uVar19 = *(undefined8 *)(lVar21 + 0x18);
          iVar9 = *piVar28 + -1;
          *(undefined8 *)(piVar28 + (long)iVar9 * 0x1c + 6) = uVar19;
          *(undefined8 *)(piVar28 + (long)iVar9 * 0x1c + 4) = *(undefined8 *)(lVar21 + 0x10);
          uVar26 = *(undefined8 *)(lVar21 + 0x30);
          *(undefined8 *)(piVar28 + (long)iVar9 * 0x1c + 0xc) = uVar26;
          if ((*(byte *)(lVar21 + 0x45) & 4) != 0) {
            *(undefined8 *)(piVar28 + (long)iVar9 * 0x1c + 0x1a) = *(undefined8 *)(lVar21 + 0x68);
            uVar26 = 0;
            *(byte *)(lVar21 + 0x45) = *(byte *)(lVar21 + 0x45) & 0xfb;
            *(undefined8 *)(lVar21 + 0x68) = 0;
            pbVar23 = (byte *)((long)piVar28 + (long)iVar9 * 0x70 + 0x45);
            *pbVar23 = *pbVar23 | 4;
          }
          *(undefined8 *)(lVar21 + 0x30) = 0;
          *(undefined1 (*) [16])(lVar21 + 0x10) = (undefined1  [16])0x0;
        }
        sqlite3SrcListDelete(*param_5,lVar21,uVar26,uVar19);
      }
      else {
        if (0 < iVar9 + -1) {
          piVar12 = piVar28 + (ulong)(iVar9 - 2) * 0x1c + 0x11;
          do {
            piVar13 = piVar12 + -0x1c;
            *(char *)(piVar12 + (ulong)(iVar9 - 2) * -0x1c + (long)(iVar9 + -1) * 0x1c) =
                 (char)*piVar12;
            piVar12 = piVar13;
          } while (piVar28 + -0xb != piVar13);
        }
        *(undefined1 *)(piVar28 + 0x11) = 0;
        uVar19 = sqlite3SelectNew(param_5,0,piVar28,0,0,0,0,0x800,0);
        uVar19 = sqlite3SrcListAppendFromTerm
                           (param_5,*(undefined8 *)(lVar6 + -0x88),0,0,lVar6 + -0x28,uVar19,
                            *(undefined8 *)(lVar6 + -0x10),*(undefined8 *)(lVar6 + 8));
        *(undefined8 *)(lVar6 + -0x88) = uVar19;
      }
    }
    break;
  case 0x71:
  case 0x7f:
    *(undefined8 *)(lVar6 + 0x20) = 0;
    *(undefined4 *)(lVar6 + 0x28) = 0;
    break;
  case 0x73:
    lVar21 = sqlite3SrcListAppend(param_5,0,lVar6 + 8,0);
    if (((1 < *(byte *)((long)param_5 + 0x10c)) && (lVar21 != 0)) &&
       (*(byte *)((long)param_5 + 0x10c) != 3)) {
      sqlite3RenameTokenMap_part_0(param_5,*(undefined8 *)(lVar21 + 0x18),lVar6 + 8);
    }
    *(long *)(lVar6 + 8) = lVar21;
    break;
  case 0x74:
    lVar21 = sqlite3SrcListAppend(param_5,0,lVar6 + -0x28,lVar6 + 8);
    if (((1 < *(byte *)((long)param_5 + 0x10c)) && (lVar21 != 0)) &&
       (*(byte *)((long)param_5 + 0x10c) != 3)) {
      sqlite3RenameTokenMap_part_0(param_5,*(undefined8 *)(lVar21 + 0x18),lVar6 + 8);
    }
    *(long *)(lVar6 + -0x28) = lVar21;
    break;
  case 0x75:
    uVar19 = sqlite3SrcListAppend(param_5,0,lVar6 + 8,0);
    *(undefined8 *)(lVar6 + 8) = uVar19;
    break;
  case 0x76:
    uVar19 = sqlite3SrcListAppend(param_5,0,lVar6 + -0x28,lVar6 + 8);
    *(undefined8 *)(lVar6 + -0x28) = uVar19;
    break;
  case 0x77:
    lVar21 = sqlite3SrcListAppend(param_5,0,lVar6 + -0x58,lVar6 + -0x28);
    *(long *)(lVar6 + -0x58) = lVar21;
    if (lVar21 != 0) {
      uVar19 = sqlite3DbStrNDup(*param_5,*(undefined8 *)(lVar6 + 8),*(undefined4 *)(lVar6 + 0x10));
      sqlite3Dequote();
      *(undefined8 *)(lVar21 + 0x20) = uVar19;
    }
    break;
  case 0x78:
    lVar21 = sqlite3SrcListAppend(param_5,0,lVar6 + -0x28,0);
    *(long *)(lVar6 + -0x28) = lVar21;
    if (lVar21 != 0) {
      uVar19 = sqlite3DbStrNDup(*param_5,*(undefined8 *)(lVar6 + 8),*(undefined4 *)(lVar6 + 0x10));
      sqlite3Dequote();
      *(undefined8 *)(lVar21 + 0x20) = uVar19;
    }
    break;
  case 0x7a:
    uVar10 = sqlite3JoinType(param_5,lVar6 + -0x10,0,0);
    *(undefined4 *)(lVar6 + -0x10) = uVar10;
    break;
  case 0x7b:
    uVar10 = sqlite3JoinType(param_5,lVar6 + -0x28,lVar6 + -0x10,0);
    *(undefined4 *)(lVar6 + -0x28) = uVar10;
    break;
  case 0x7c:
    uVar10 = sqlite3JoinType(param_5,lVar6 + -0x40,lVar6 + -0x28,lVar6 + -0x10);
    *(undefined4 *)(lVar6 + -0x40) = uVar10;
    break;
  case 0x7d:
  case 0x91:
  case 0x98:
  case 0x9a:
  case 0xe1:
  case 0xf6:
  case 0x108:
  case 0x11b:
    *(undefined8 *)(lVar6 + -0x10) = *(undefined8 *)(lVar6 + 8);
    break;
  case 0x7e:
  case 0x90:
  case 0x92:
  case 0x97:
  case 0x99:
  case 0xe2:
  case 0xe4:
  case 0xf7:
    *(undefined8 *)(lVar6 + 0x20) = 0;
    break;
  case 0x80:
    *(undefined8 *)(lVar6 + -0x28) = *(undefined8 *)(lVar6 + 8);
    *(undefined8 *)(lVar6 + -0x20) = *(undefined8 *)(lVar6 + 0x10);
    break;
  case 0x81:
    *(undefined8 *)(lVar6 + -0x10) = 0;
    *(undefined4 *)(lVar6 + -8) = 1;
    break;
  case 0x82:
    *(undefined8 *)(lVar6 + -0x40) = *(undefined8 *)(lVar6 + -0x10);
    break;
  case 0x83:
  case 0xad:
    *(undefined8 *)(lVar6 + 0x20) = 0;
    break;
  case 0x85:
  case 0x8f:
    *(undefined8 *)(lVar6 + -0x28) = *(undefined8 *)(lVar6 + 8);
    break;
  case 0x86:
    piVar28 = (int *)sqlite3ExprListAppend
                               (param_5,*(undefined8 *)(lVar6 + -0x58),
                                *(undefined8 *)(lVar6 + -0x28));
    *(int **)(lVar6 + -0x58) = piVar28;
    if (piVar28 != (int *)0x0) {
      iVar9 = *(int *)(lVar6 + -0x10);
      iVar36 = *(int *)(lVar6 + 8);
      if (iVar9 == -1) {
        iVar9 = 0;
      }
      lVar21 = (long)(*piVar28 + -1);
      *(byte *)(piVar28 + lVar21 * 6 + 6) = (byte)iVar9;
      if ((iVar36 != -1) &&
         (pbVar23 = (byte *)((long)piVar28 + lVar21 * 0x18 + 0x19), *pbVar23 = *pbVar23 | 0x20,
         iVar36 != iVar9)) {
        *(byte *)(piVar28 + lVar21 * 6 + 6) = (byte)iVar9 | 2;
      }
    }
    break;
  case 0x87:
    piVar28 = (int *)sqlite3ExprListAppendNew(*param_5,*(undefined8 *)(lVar6 + -0x28));
    *(int **)(lVar6 + -0x28) = piVar28;
    if (piVar28 != (int *)0x0) {
      iVar9 = *(int *)(lVar6 + -0x10);
      iVar36 = *(int *)(lVar6 + 8);
      if (iVar9 == -1) {
        iVar9 = 0;
      }
      lVar21 = (long)(*piVar28 + -1);
      *(byte *)(piVar28 + lVar21 * 6 + 6) = (byte)iVar9;
      if ((iVar36 != -1) &&
         (pbVar23 = (byte *)((long)piVar28 + lVar21 * 0x18 + 0x19), *pbVar23 = *pbVar23 | 0x20,
         iVar36 != iVar9)) {
        *(byte *)(piVar28 + lVar21 * 6 + 6) = (byte)iVar9 | 2;
      }
    }
    break;
  case 0x88:
  case 0xd4:
  case 0xd7:
    *(undefined4 *)(lVar6 + 8) = 0;
    break;
  case 0x8a:
  case 0x8d:
    *(undefined4 *)(lVar6 + 0x20) = 0xffffffff;
    break;
  case 0x8b:
    *(undefined4 *)(lVar6 + -0x10) = 0;
    break;
  case 0x8c:
    *(undefined4 *)(lVar6 + -0x10) = 1;
    break;
  case 0x93:
    uVar19 = sqlite3PExpr(param_5,0x93,*(undefined8 *)(lVar6 + 8),0);
    *(undefined8 *)(lVar6 + -0x10) = uVar19;
    break;
  case 0x94:
    uVar19 = sqlite3PExpr(param_5,0x93,*(undefined8 *)(lVar6 + -0x28),*(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x40) = uVar19;
    break;
  case 0x95:
    uVar19 = sqlite3PExpr(param_5,0x93,*(undefined8 *)(lVar6 + 8),*(undefined8 *)(lVar6 + -0x28));
    *(undefined8 *)(lVar6 + -0x40) = uVar19;
    break;
  case 0x96:
    sqlite3SrcListIndexedBy(param_5,*(undefined8 *)(lVar6 + -0x28),lVar6 + -0x10);
    sqlite3DeleteFrom_constprop_0(param_5,*(undefined8 *)(lVar6 + -0x28),*(undefined8 *)(lVar6 + 8))
    ;
    break;
  case 0x9b:
    sqlite3AddReturning(param_5,*(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x10) = 0;
    break;
  case 0x9c:
    sqlite3AddReturning(param_5,*(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x40) = *(undefined8 *)(lVar6 + -0x28);
    break;
  case 0x9d:
    sqlite3SrcListIndexedBy(param_5,*(undefined8 *)(lVar6 + -0x70),lVar6 + -0x58);
    if ((*(int **)(lVar6 + -0x28) != (int *)0x0) &&
       (*(int *)(*param_5 + 0x90) < **(int **)(lVar6 + -0x28))) {
      sqlite3ErrorMsg(param_5,"too many columns in %s","set list");
    }
    uVar19 = sqlite3SrcListAppendList
                       (param_5,*(undefined8 *)(lVar6 + -0x70),*(undefined8 *)(lVar6 + -0x10));
    *(undefined8 *)(lVar6 + -0x70) = uVar19;
    sqlite3Update_constprop_0
              (param_5,uVar19,*(undefined8 *)(lVar6 + -0x28),*(undefined8 *)(lVar6 + 8),
               *(undefined4 *)(lVar6 + -0x88),0);
    break;
  case 0x9e:
    lVar21 = sqlite3ExprListAppend
                       (param_5,*(undefined8 *)(lVar6 + -0x58),*(undefined8 *)(lVar6 + 8));
    *(long *)(lVar6 + -0x58) = lVar21;
    if (lVar21 != 0) {
      sqlite3ExprListSetName_part_0(param_5,lVar21,lVar6 + -0x28,1);
    }
    break;
  case 0x9f:
    uVar19 = sqlite3ExprListAppendVector
                       (param_5,*(undefined8 *)(lVar6 + -0x88),*(undefined8 *)(lVar6 + -0x40),
                        *(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x88) = uVar19;
    break;
  case 0xa0:
    lVar21 = sqlite3ExprListAppendNew(*param_5,*(undefined8 *)(lVar6 + 8));
    if (lVar21 != 0) {
      sqlite3ExprListSetName_part_0(param_5,lVar21,lVar6 + -0x28,1);
    }
    *(long *)(lVar6 + -0x28) = lVar21;
    break;
  case 0xa1:
    uVar19 = sqlite3ExprListAppendVector
                       (param_5,0,*(undefined8 *)(lVar6 + -0x40),*(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x58) = uVar19;
    break;
  case 0xa2:
    sqlite3Insert(param_5,*(undefined8 *)(lVar6 + -0x40),*(undefined8 *)(lVar6 + -0x10),
                  *(undefined8 *)(lVar6 + -0x28),*(undefined4 *)(lVar6 + -0x70),
                  *(undefined8 *)(lVar6 + 8));
    break;
  case 0xa3:
    sqlite3Insert(param_5,*(undefined8 *)(lVar6 + -0x58),0,*(undefined8 *)(lVar6 + -0x40),
                  *(undefined4 *)(lVar6 + -0x88),0);
    break;
  case 0xa4:
    *(undefined8 *)(lVar6 + 0x20) = 0;
    break;
  case 0xa5:
    *(undefined8 *)(lVar6 + -0x10) = 0;
    sqlite3AddReturning(param_5,*(undefined8 *)(lVar6 + 8));
    break;
  case 0xa6:
    uVar19 = sqlite3UpsertNew(*param_5,*(undefined8 *)(lVar6 + -0xb8),*(undefined8 *)(lVar6 + -0x88)
                              ,*(undefined8 *)(lVar6 + -0x28),*(undefined8 *)(lVar6 + -0x10),
                              *(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x100) = uVar19;
    break;
  case 0xa7:
    uVar19 = sqlite3UpsertNew(*param_5,*(undefined8 *)(lVar6 + -0x70),*(undefined8 *)(lVar6 + -0x40)
                              ,0,0,*(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0xb8) = uVar19;
    break;
  case 0xa8:
    pauVar14 = (undefined1 (*) [16])sqlite3DbMallocZero(*param_5,0x58);
    if (pauVar14 != (undefined1 (*) [16])0x0) {
      pauVar14[2][8] = 0;
      *(undefined8 *)pauVar14[2] = 0;
      *pauVar14 = (undefined1  [16])0x0;
      pauVar14[1] = (undefined1  [16])0x0;
    }
    *(undefined1 (**) [16])(lVar6 + -0x58) = pauVar14;
    break;
  case 0xa9:
    uVar19 = sqlite3UpsertNew(*param_5,0,0,*(undefined8 *)(lVar6 + -0x28),
                              *(undefined8 *)(lVar6 + -0x10),0);
    *(undefined8 *)(lVar6 + -0xa0) = uVar19;
    break;
  case 0xaa:
    sqlite3AddReturning(param_5,*(undefined8 *)(lVar6 + 8));
    break;
  case 0xae:
    *(undefined8 *)(lVar6 + -0x28) = *(undefined8 *)(lVar6 + -0x10);
    break;
  case 0xaf:
    uVar19 = sqlite3IdListAppend(param_5,*(undefined8 *)(lVar6 + -0x28),lVar6 + 8);
    *(undefined8 *)(lVar6 + -0x28) = uVar19;
    break;
  case 0xb0:
    uVar19 = sqlite3IdListAppend(param_5,0,lVar6 + 8);
    *(undefined8 *)(lVar6 + 8) = uVar19;
    break;
  case 0xb1:
    *(undefined8 *)(lVar6 + -0x28) = *(undefined8 *)(lVar6 + -0x10);
    break;
  case 0xb2:
  case 0xb3:
    uVar19 = tokenExpr(param_5,0x3b,*(undefined8 *)(lVar6 + 8),*(undefined8 *)(lVar6 + 0x10));
    *(undefined8 *)(lVar6 + 8) = uVar19;
    break;
  case 0xb4:
    uVar19 = sqlite3ExprAlloc(*param_5,0x3b,lVar6 + -0x28,1);
    uVar26 = sqlite3ExprAlloc(*param_5,0x3b,lVar6 + 8,1);
    if ((1 < *(byte *)((long)param_5 + 0x10c)) && (*(byte *)((long)param_5 + 0x10c) != 3)) {
      puVar18 = (undefined8 *)sqlite3DbMallocZero(*param_5,0x20);
      if (puVar18 != (undefined8 *)0x0) {
        uVar17 = *(undefined8 *)(lVar6 + 8);
        uVar27 = *(undefined8 *)(lVar6 + 0x10);
        lVar21 = param_5[0x31];
        *puVar18 = uVar26;
        puVar18[3] = lVar21;
        puVar18[1] = uVar17;
        puVar18[2] = uVar27;
        param_5[0x31] = (long)puVar18;
      }
      if ((*(char *)((long)param_5 + 0x10c) != '\x03') &&
         (puVar18 = (undefined8 *)sqlite3DbMallocZero(*param_5,0x20), puVar18 != (undefined8 *)0x0))
      {
        uVar17 = *(undefined8 *)(lVar6 + -0x28);
        uVar27 = *(undefined8 *)(lVar6 + -0x20);
        lVar21 = param_5[0x31];
        *puVar18 = uVar19;
        puVar18[3] = lVar21;
        puVar18[1] = uVar17;
        puVar18[2] = uVar27;
        param_5[0x31] = (long)puVar18;
      }
    }
    uVar19 = sqlite3PExpr(param_5,0x8c,uVar19,uVar26);
    *(undefined8 *)(lVar6 + -0x28) = uVar19;
    break;
  case 0xb5:
    uVar19 = sqlite3ExprAlloc(*param_5,0x3b,lVar6 + -0x58,1);
    uVar26 = sqlite3ExprAlloc(*param_5,0x3b,lVar6 + -0x28,1);
    uVar17 = sqlite3ExprAlloc(*param_5,0x3b,lVar6 + 8,1);
    uVar27 = sqlite3PExpr(param_5,0x8c,uVar26,uVar17);
    if ((1 < *(byte *)((long)param_5 + 0x10c)) && (*(byte *)((long)param_5 + 0x10c) != 3)) {
      puVar18 = (undefined8 *)sqlite3DbMallocZero(*param_5,0x20);
      if (puVar18 != (undefined8 *)0x0) {
        uVar7 = *(undefined8 *)(lVar6 + 8);
        uVar8 = *(undefined8 *)(lVar6 + 0x10);
        lVar21 = param_5[0x31];
        *puVar18 = uVar17;
        puVar18[3] = lVar21;
        puVar18[1] = uVar7;
        puVar18[2] = uVar8;
        param_5[0x31] = (long)puVar18;
      }
      if ((*(char *)((long)param_5 + 0x10c) != '\x03') &&
         (puVar18 = (undefined8 *)sqlite3DbMallocZero(*param_5,0x20), puVar18 != (undefined8 *)0x0))
      {
        uVar17 = *(undefined8 *)(lVar6 + -0x28);
        uVar7 = *(undefined8 *)(lVar6 + -0x20);
        lVar21 = param_5[0x31];
        *puVar18 = uVar26;
        puVar18[3] = lVar21;
        puVar18[1] = uVar17;
        puVar18[2] = uVar7;
        param_5[0x31] = (long)puVar18;
      }
    }
    uVar19 = sqlite3PExpr(param_5,0x8c,uVar19,uVar27);
    *(undefined8 *)(lVar6 + -0x58) = uVar19;
    break;
  case 0xb6:
  case 0xb7:
    uVar19 = tokenExpr(param_5,*(undefined2 *)(lVar6 + 2),*(undefined8 *)(lVar6 + 8),
                       *(undefined8 *)(lVar6 + 0x10));
    *(undefined8 *)(lVar6 + 8) = uVar19;
    break;
  case 0xb8:
    uVar19 = sqlite3ExprAlloc(*param_5,0x9a,lVar6 + 8,1);
    *(undefined8 *)(lVar6 + 8) = uVar19;
    break;
  case 0xb9:
    if ((**(char **)(lVar6 + 8) == '#') &&
       ((sqlite3CtypeMap[(byte)(*(char **)(lVar6 + 8))[1]] & 4) != 0)) {
      local_78 = *(undefined1 (*) [16])(lVar6 + 8);
      if (*(char *)((long)param_5 + 0x1e) == '\0') {
        sqlite3ErrorMsg(param_5,"near \"%T\": syntax error",local_78);
        *(undefined8 *)(lVar6 + 8) = 0;
      }
      else {
        lVar21 = sqlite3PExpr(param_5,0xaf,0,0);
        *(long *)(lVar6 + 8) = lVar21;
        if (lVar21 != 0) {
          sqlite3GetInt32(local_78._0_8_ + 1,lVar21 + 0x2c);
        }
      }
    }
    else {
      uVar10 = *(undefined4 *)(lVar6 + 0x10);
      uVar19 = tokenExpr(param_5,0x9b,*(undefined8 *)(lVar6 + 8),*(undefined8 *)(lVar6 + 0x10));
      *(undefined8 *)(lVar6 + 8) = uVar19;
      sqlite3ExprAssignVarNumber(param_5,uVar19,uVar10);
    }
    break;
  case 0xba:
    lVar21 = *(long *)(lVar6 + -0x28);
    if ((*(int *)(lVar6 + 0x10) != 0) &&
       (lVar20 = sqlite3ExprAlloc(*param_5,0x70,lVar6 + 8,1), lVar20 != 0)) {
      *(long *)(lVar20 + 0x10) = lVar21;
      *(uint *)(lVar20 + 4) = *(uint *)(lVar20 + 4) | 0x1100;
      lVar21 = lVar20;
    }
    *(long *)(lVar6 + -0x28) = lVar21;
    break;
  case 0xbb:
    lVar20 = sqlite3ExprAlloc(*param_5,0x24,lVar6 + -0x10,1);
    lVar21 = *(long *)(lVar6 + -0x40);
    *(long *)(lVar6 + -0x70) = lVar20;
    if (lVar20 == 0) {
      if (lVar21 != 0) {
        sqlite3ExprDeleteNN(*param_5);
      }
    }
    else {
      if (lVar21 != 0) {
        uVar31 = *(uint *)(lVar21 + 4);
        *(long *)(lVar20 + 0x10) = lVar21;
        *(uint *)(lVar20 + 4) = *(uint *)(lVar20 + 4) | uVar31 & 0x200104;
      }
      exprSetHeight(lVar20);
    }
    break;
  case 0xbc:
    uVar19 = sqlite3ExprFunction(param_5,*(undefined8 *)(lVar6 + -0x10),lVar6 + -0x58,
                                 *(undefined4 *)(lVar6 + -0x28));
    *(undefined8 *)(lVar6 + -0x58) = uVar19;
    break;
  case 0xbd:
    uVar19 = sqlite3ExprFunction(param_5,0,lVar6 + -0x40,0);
    *(undefined8 *)(lVar6 + -0x40) = uVar19;
    break;
  case 0xbe:
    lVar20 = sqlite3ExprFunction(param_5,*(undefined8 *)(lVar6 + -0x28),lVar6 + -0x70,
                                 *(undefined4 *)(lVar6 + -0x40));
    lVar21 = *(long *)(lVar6 + 8);
    if (lVar20 == 0) {
      sqlite3WindowDelete(*param_5);
    }
    else {
      *(long *)(lVar20 + 0x40) = lVar21;
      uVar31 = *(uint *)(lVar20 + 4);
      *(uint *)(lVar20 + 4) = uVar31 | 0x1000000;
      *(long *)(lVar21 + 0x70) = lVar20;
      if (((uVar31 & 2) != 0) && (*(char *)(lVar21 + 0x20) != -0x5b)) {
        sqlite3ErrorMsg(param_5,"DISTINCT is not supported for window functions");
      }
    }
    *(long *)(lVar6 + -0x70) = lVar20;
    break;
  case 0xbf:
    lVar20 = sqlite3ExprFunction(param_5,0,lVar6 + -0x58,0);
    lVar21 = *(long *)(lVar6 + 8);
    if (lVar20 == 0) {
      sqlite3WindowDelete(*param_5);
    }
    else {
      *(long *)(lVar20 + 0x40) = lVar21;
      uVar31 = *(uint *)(lVar20 + 4);
      *(uint *)(lVar20 + 4) = uVar31 | 0x1000000;
      *(long *)(lVar21 + 0x70) = lVar20;
      if (((uVar31 & 2) != 0) && (*(char *)(lVar21 + 0x20) != -0x5b)) {
        sqlite3ErrorMsg(param_5,"DISTINCT is not supported for window functions");
      }
    }
    *(long *)(lVar6 + -0x58) = lVar20;
    break;
  case 0xc0:
    uVar19 = sqlite3ExprFunction(param_5,0,lVar6 + 8,0);
    *(undefined8 *)(lVar6 + 8) = uVar19;
    break;
  case 0xc1:
    piVar28 = (int *)sqlite3ExprListAppend
                               (param_5,*(undefined8 *)(lVar6 + -0x40),
                                *(undefined8 *)(lVar6 + -0x10));
    lVar21 = sqlite3PExpr(param_5,0xb0,0,0);
    *(long *)(lVar6 + -0x58) = lVar21;
    if (lVar21 == 0) {
      if (piVar28 != (int *)0x0) {
        exprListDeleteNN(*param_5,piVar28);
      }
    }
    else {
      iVar9 = *piVar28;
      *(int **)(lVar21 + 0x20) = piVar28;
      if (iVar9 != 0) {
        *(uint *)(lVar21 + 4) =
             *(uint *)(lVar21 + 4) | *(uint *)(*(long *)(piVar28 + 2) + 4) & 0x200104;
      }
    }
    break;
  case 0xc2:
    uVar19 = sqlite3ExprAnd(param_5,*(undefined8 *)(lVar6 + -0x28),*(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x28) = uVar19;
    break;
  case 0xc3:
  case 0xc4:
  case 0xc5:
  case 0xc6:
  case 199:
  case 200:
  case 0xc9:
    uVar19 = sqlite3PExpr(param_5,*(undefined2 *)(lVar6 + -0x16),*(undefined8 *)(lVar6 + -0x28),
                          *(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x28) = uVar19;
    break;
  case 0xca:
    *(undefined8 *)(lVar6 + -0x10) = *(undefined8 *)(lVar6 + 8);
    *(undefined8 *)(lVar6 + -8) = *(undefined8 *)(lVar6 + 0x10);
    *(uint *)(lVar6 + -8) = *(uint *)(lVar6 + -8) | 0x80000000;
    break;
  case 0xcb:
    uVar31 = *(uint *)(lVar6 + -8);
    lVar21 = *param_5;
    *(uint *)(lVar6 + -8) = uVar31 & 0x7fffffff;
    uVar19 = sqlite3ExprListAppendNew(lVar21,*(undefined8 *)(lVar6 + 8));
    uVar19 = sqlite3ExprListAppend(param_5,uVar19,*(undefined8 *)(lVar6 + -0x28));
    lVar21 = sqlite3ExprFunction(param_5,uVar19,lVar6 + -0x10,0);
    *(long *)(lVar6 + -0x28) = lVar21;
    if ((int)uVar31 < 0) {
      lVar21 = sqlite3PExpr(param_5,0x13,lVar21,0);
      *(long *)(lVar6 + -0x28) = lVar21;
    }
    if (lVar21 != 0) {
      *(uint *)(lVar21 + 4) = *(uint *)(lVar21 + 4) | 0x80;
    }
    break;
  case 0xcc:
    uVar31 = *(uint *)(lVar6 + -0x38);
    lVar21 = *param_5;
    *(uint *)(lVar6 + -0x38) = uVar31 & 0x7fffffff;
    uVar19 = sqlite3ExprListAppendNew(lVar21,*(undefined8 *)(lVar6 + -0x28));
    uVar19 = sqlite3ExprListAppend(param_5,uVar19,*(undefined8 *)(lVar6 + -0x58));
    uVar19 = sqlite3ExprListAppend(param_5,uVar19,*(undefined8 *)(lVar6 + 8));
    lVar21 = sqlite3ExprFunction(param_5,uVar19,lVar6 + -0x40,0);
    *(long *)(lVar6 + -0x58) = lVar21;
    if ((int)uVar31 < 0) {
      lVar21 = sqlite3PExpr(param_5,0x13,lVar21,0);
      *(long *)(lVar6 + -0x58) = lVar21;
    }
    if (lVar21 != 0) {
      *(uint *)(lVar21 + 4) = *(uint *)(lVar21 + 4) | 0x80;
    }
    break;
  case 0xcd:
    uVar19 = sqlite3PExpr(param_5,*(undefined2 *)(lVar6 + 2),*(undefined8 *)(lVar6 + -0x10),0);
    *(undefined8 *)(lVar6 + -0x10) = uVar19;
    break;
  case 0xce:
    uVar19 = sqlite3PExpr(param_5,0x33,*(undefined8 *)(lVar6 + -0x28),0);
    *(undefined8 *)(lVar6 + -0x28) = uVar19;
    break;
  case 0xcf:
    puVar24 = (undefined1 *)sqlite3PExpr(param_5,0x2d,*(undefined8 *)(lVar6 + -0x28));
    *(undefined1 **)(lVar6 + -0x28) = puVar24;
    if (((puVar24 != (undefined1 *)0x0) && (*(char **)(lVar6 + 8) != (char *)0x0)) &&
       ((**(char **)(lVar6 + 8) == 'x' && (*(byte *)((long)param_5 + 0x10c) < 2)))) {
      lVar21 = *param_5;
      *puVar24 = 0x32;
      if (*(long *)(puVar24 + 0x18) != 0) {
        sqlite3ExprDeleteNN(lVar21);
      }
      *(undefined8 *)(puVar24 + 0x18) = 0;
    }
    break;
  case 0xd0:
    puVar24 = (undefined1 *)
              sqlite3PExpr(param_5,0xaa,*(undefined8 *)(lVar6 + -0x40),*(undefined8 *)(lVar6 + 8));
    *(undefined1 **)(lVar6 + -0x40) = puVar24;
    if ((((puVar24 != (undefined1 *)0x0) && (*(char **)(lVar6 + 8) != (char *)0x0)) &&
        (**(char **)(lVar6 + 8) == 'x')) && (*(byte *)((long)param_5 + 0x10c) < 2)) {
      lVar21 = *param_5;
      *puVar24 = 0x33;
      if (*(long *)(puVar24 + 0x18) != 0) {
        sqlite3ExprDeleteNN(lVar21);
      }
      *(undefined8 *)(puVar24 + 0x18) = 0;
    }
    break;
  case 0xd1:
  case 0xd2:
    uVar19 = sqlite3PExpr(param_5,*(undefined2 *)(lVar6 + -0x16),*(undefined8 *)(lVar6 + 8),0);
    *(undefined8 *)(lVar6 + -0x10) = uVar19;
    break;
  case 0xd3:
    uVar19 = sqlite3PExpr(param_5,(*(short *)(lVar6 + -0x16) == 0x6a) + -0x54,
                          *(undefined8 *)(lVar6 + 8),0);
    *(undefined8 *)(lVar6 + -0x10) = uVar19;
    break;
  case 0xd6:
    uVar19 = sqlite3ExprListAppendNew(*param_5,*(undefined8 *)(lVar6 + -0x28));
    lVar21 = sqlite3ExprListAppend(param_5,uVar19,*(undefined8 *)(lVar6 + 8));
    lVar20 = sqlite3PExpr(param_5,0x30,*(undefined8 *)(lVar6 + -0x58),0);
    *(long *)(lVar6 + -0x58) = lVar20;
    if (lVar20 == 0) {
      if (lVar21 != 0) {
        exprListDeleteNN(*param_5,lVar21);
      }
    }
    else {
      *(long *)(lVar20 + 0x20) = lVar21;
    }
    if (*(int *)(lVar6 + -0x40) != 0) {
      uVar19 = sqlite3PExpr(param_5,0x13,*(undefined8 *)(lVar6 + -0x58),0);
      *(undefined8 *)(lVar6 + -0x58) = uVar19;
    }
    break;
  case 0xd9:
    piVar28 = *(int **)(lVar6 + -0x10);
    if (piVar28 == (int *)0x0) {
      lVar21 = *(long *)(lVar6 + -0x58);
      if (lVar21 != 0) {
        bVar1 = *(byte *)((long)param_5 + 0x10c);
        if (1 < bVar1) {
          puVar39 = (undefined4 *)(auStack_68 + 8);
          for (lVar20 = 6; lVar20 != 0; lVar20 = lVar20 + -1) {
            *puVar39 = 0;
            puVar39 = puVar39 + 1;
          }
          *(undefined1 *)((long)param_5 + 0x10c) = 3;
          local_78._8_8_ = renameUnmapExprCb;
          local_78._0_8_ = param_5;
          auStack_68._0_8_ = renameUnmapSelectCb;
          walkExpr(local_78);
          *(byte *)((long)param_5 + 0x10c) = bVar1;
        }
        sqlite3ExprDeleteNN(*param_5,lVar21);
      }
      if (*(int *)(lVar6 + -0x40) == 0) {
        pcVar32 = "0";
      }
      else {
        pcVar32 = "1";
      }
      uVar19 = sqlite3Expr(*param_5,0x9a,pcVar32);
      *(undefined8 *)(lVar6 + -0x58) = uVar19;
      break;
    }
    if (*piVar28 == 1) {
      lVar21 = *(long *)(piVar28 + 2);
      local_50 = 0;
      local_58._0_6_ = CONCAT24(1,(undefined4)local_58);
      local_78._8_8_ = exprNodeIsConstant;
      auStack_68._0_8_ = sqlite3SelectWalkFail;
      if (lVar21 != 0) {
        walkExpr(local_78,lVar21);
        if (local_58._4_2_ == 0) goto LAB_004a25fb;
      }
      pcVar32 = *(char **)(lVar6 + -0x58);
      if (*pcVar32 == -0x50) goto LAB_004a25ff;
      lVar20 = *param_5;
      *(undefined8 *)(*(long *)(lVar6 + -0x10) + 8) = 0;
      exprListDeleteNN(lVar20);
      uVar19 = sqlite3PExpr(param_5,0xad,lVar21,0);
      uVar19 = sqlite3PExpr(param_5,0x35,*(undefined8 *)(lVar6 + -0x58),uVar19);
      *(undefined8 *)(lVar6 + -0x58) = uVar19;
    }
    else {
LAB_004a25fb:
      pcVar32 = *(char **)(lVar6 + -0x58);
LAB_004a25ff:
      lVar21 = sqlite3PExpr(param_5,0x31,pcVar32,0);
      piVar28 = *(int **)(lVar6 + -0x10);
      *(long *)(lVar6 + -0x58) = lVar21;
      if (lVar21 == 0) {
        if (piVar28 != (int *)0x0) {
          exprListDeleteNN(*param_5,piVar28);
        }
      }
      else if (**(char **)(lVar21 + 0x10) == -0x50) {
        if (0 < *piVar28) {
          puVar24 = (undefined1 *)0x0;
          iVar36 = 0;
          piVar12 = piVar28 + 2;
          iVar9 = **(int **)(*(char **)(lVar21 + 0x10) + 0x20);
          do {
            pcVar32 = *(char **)piVar12;
            iVar33 = 1;
            if (*pcVar32 == -0x50) {
              iVar33 = **(int **)(pcVar32 + 0x20);
            }
            if (iVar9 != iVar33) {
              if (iVar33 < 2) {
                pcVar32 = "";
              }
              else {
                pcVar32 = "s";
              }
              sqlite3ErrorMsg(param_5,"IN(...) element has %d term%s - expected %d",iVar33,pcVar32,
                              iVar9);
              break;
            }
            puVar29 = (undefined1 *)
                      sqlite3SelectNew(param_5,*(undefined8 *)(pcVar32 + 0x20),0,0,0,0,0,0x200,0);
            pcVar32[0x20] = '\0';
            pcVar32[0x21] = '\0';
            pcVar32[0x22] = '\0';
            pcVar32[0x23] = '\0';
            pcVar32[0x24] = '\0';
            pcVar32[0x25] = '\0';
            pcVar32[0x26] = '\0';
            pcVar32[0x27] = '\0';
            if (puVar29 != (undefined1 *)0x0) {
              if (puVar24 != (undefined1 *)0x0) {
                *puVar29 = 0x86;
                *(undefined1 **)(puVar29 + 0x50) = puVar24;
              }
              puVar24 = puVar29;
            }
            iVar36 = iVar36 + 1;
            piVar12 = piVar12 + 6;
          } while (iVar36 < *piVar28);
          if (puVar24 != (undefined1 *)0x0) {
            if (*(long *)(puVar24 + 0x50) != 0) {
              *(uint *)(puVar24 + 4) = *(uint *)(puVar24 + 4) | 0x400;
            }
            exprListDeleteNN(*param_5,piVar28);
            if (*(long *)(puVar24 + 0x50) != 0) {
              parserDoubleLinkSelect_part_0(param_5,puVar24);
            }
            sqlite3PExprAddSelect(param_5,*(undefined8 *)(lVar6 + -0x58),puVar24);
            goto LAB_004a266d;
          }
        }
        exprListDeleteNN(*param_5,piVar28);
      }
      else {
        lVar20 = param_5[6];
        *(int **)(lVar21 + 0x20) = piVar28;
        if (((int)lVar20 == 0) &&
           (exprSetHeight(lVar21), *(int *)(*param_5 + 0x94) < *(int *)(lVar21 + 0x28))) {
          sqlite3ErrorMsg(param_5,"Expression tree is too large (maximum depth %d)");
        }
      }
    }
LAB_004a266d:
    if (*(int *)(lVar6 + -0x40) != 0) {
      uVar19 = sqlite3PExpr(param_5,0x13,*(undefined8 *)(lVar6 + -0x58),0);
      *(undefined8 *)(lVar6 + -0x58) = uVar19;
    }
    break;
  case 0xda:
    uVar19 = sqlite3PExpr(param_5,0x89,0,0);
    *(undefined8 *)(lVar6 + -0x28) = uVar19;
    sqlite3PExprAddSelect(param_5,uVar19,*(undefined8 *)(lVar6 + -0x10));
    break;
  case 0xdb:
    uVar19 = sqlite3PExpr(param_5,0x31,*(undefined8 *)(lVar6 + -0x58),0);
    *(undefined8 *)(lVar6 + -0x58) = uVar19;
    sqlite3PExprAddSelect(param_5,uVar19,*(undefined8 *)(lVar6 + -0x10));
    if (*(int *)(lVar6 + -0x40) != 0) {
      uVar19 = sqlite3PExpr(param_5,0x13,*(undefined8 *)(lVar6 + -0x58),0);
      *(undefined8 *)(lVar6 + -0x58) = uVar19;
    }
    break;
  case 0xdc:
    piVar28 = (int *)sqlite3SrcListAppend(param_5,0,lVar6 + -0x28,lVar6 + -0x10);
    lVar20 = sqlite3SelectNew(param_5,0,piVar28,0,0,0,0,0,0);
    lVar21 = *(long *)(lVar6 + 8);
    if (lVar21 != 0) {
      if ((lVar20 == 0) || (piVar28 == (int *)0x0)) {
        exprListDeleteNN(*param_5);
      }
      else {
        iVar9 = *piVar28;
        pbVar23 = (byte *)((long)piVar28 + (long)(iVar9 + -1) * 0x70 + 0x45);
        *pbVar23 = *pbVar23 | 4;
        *(long *)(piVar28 + (long)(iVar9 + -1) * 0x1c + 0x1a) = lVar21;
      }
    }
    uVar19 = sqlite3PExpr(param_5,0x31,*(undefined8 *)(lVar6 + -0x58),0);
    *(undefined8 *)(lVar6 + -0x58) = uVar19;
    sqlite3PExprAddSelect(param_5,uVar19,lVar20);
    if (*(int *)(lVar6 + -0x40) != 0) {
      uVar19 = sqlite3PExpr(param_5,0x13,*(undefined8 *)(lVar6 + -0x58),0);
      *(undefined8 *)(lVar6 + -0x58) = uVar19;
    }
    break;
  case 0xdd:
    uVar19 = sqlite3PExpr(param_5,0x14,0,0);
    *(undefined8 *)(lVar6 + -0x40) = uVar19;
    sqlite3PExprAddSelect(param_5,uVar19,*(undefined8 *)(lVar6 + -0x10));
    break;
  case 0xde:
    lVar20 = sqlite3PExpr(param_5,0x9c,*(undefined8 *)(lVar6 + -0x40),0);
    lVar21 = *(long *)(lVar6 + -0x28);
    *(long *)(lVar6 + -0x58) = lVar20;
    if (lVar20 == 0) {
      if (lVar21 != 0) {
        exprListDeleteNN(*param_5);
      }
      if (*(long *)(lVar6 + -0x10) != 0) {
        sqlite3ExprDeleteNN(*param_5);
      }
    }
    else {
      if (*(long *)(lVar6 + -0x10) != 0) {
        lVar21 = sqlite3ExprListAppend(param_5);
        lVar20 = *(long *)(lVar6 + -0x58);
      }
      lVar35 = param_5[6];
      *(long *)(lVar20 + 0x20) = lVar21;
      if (((int)lVar35 == 0) &&
         (exprSetHeight(lVar20), *(int *)(*param_5 + 0x94) < *(int *)(lVar20 + 0x28))) {
        sqlite3ErrorMsg(param_5,"Expression tree is too large (maximum depth %d)");
      }
    }
    break;
  case 0xdf:
    uVar19 = sqlite3ExprListAppend
                       (param_5,*(undefined8 *)(lVar6 + -0x58),*(undefined8 *)(lVar6 + -0x28));
    *(undefined8 *)(lVar6 + -0x58) = uVar19;
    uVar19 = sqlite3ExprListAppend(param_5,uVar19,*(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x58) = uVar19;
    break;
  case 0xe0:
    uVar19 = sqlite3ExprListAppendNew(*param_5,*(undefined8 *)(lVar6 + -0x28));
    *(undefined8 *)(lVar6 + -0x40) = uVar19;
    uVar19 = sqlite3ExprListAppend(param_5,uVar19,*(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x40) = uVar19;
    break;
  case 0xe6:
    uVar19 = sqlite3ExprListAppend
                       (param_5,*(undefined8 *)(lVar6 + -0x28),*(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x28) = uVar19;
    break;
  case 0xe7:
    uVar19 = sqlite3ExprListAppendNew(*param_5,*(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + 8) = uVar19;
    break;
  case 0xe9:
  case 0xee:
    *(undefined8 *)(lVar6 + -0x28) = *(undefined8 *)(lVar6 + -0x10);
    break;
  case 0xea:
    uVar19 = *(undefined8 *)(lVar6 + 8);
    uVar10 = *(undefined4 *)(lVar6 + -0xe8);
    uVar26 = *(undefined8 *)(lVar6 + -0x28);
    uVar5 = *(undefined4 *)(lVar6 + -0xb8);
    uVar17 = sqlite3SrcListAppend(param_5,0,lVar6 + -0x58,0);
    sqlite3CreateIndex(param_5,lVar6 + -0xa0,lVar6 + -0x88,uVar17,uVar26,uVar10,lVar6 + -0x100,
                       uVar19,0,uVar5,0);
    if (((1 < *(byte *)((long)param_5 + 0x10c)) &&
        ((undefined8 *)param_5[0x28] != (undefined8 *)0x0)) &&
       (*(byte *)((long)param_5 + 0x10c) != 3)) {
      sqlite3RenameTokenMap_part_0(param_5,*(undefined8 *)param_5[0x28],lVar6 + -0x58);
    }
    break;
  case 0xeb:
  case 0x115:
    *(undefined4 *)(lVar6 + 8) = 2;
    break;
  case 0xec:
    *(undefined4 *)(lVar6 + 0x20) = 0;
    break;
  case 0xef:
    uVar19 = parserAddExprIdListTerm
                       (param_5,*(undefined8 *)(lVar6 + -0x58),lVar6 + -0x28,
                        *(undefined4 *)(lVar6 + -0x10),*(undefined4 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x58) = uVar19;
    break;
  case 0xf0:
    uVar19 = parserAddExprIdListTerm
                       (param_5,0,lVar6 + -0x28,*(undefined4 *)(lVar6 + -0x10),
                        *(undefined4 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x28) = uVar19;
    break;
  case 0xf3:
    sqlite3DropIndex(param_5,*(undefined8 *)(lVar6 + 8),*(undefined4 *)(lVar6 + -0x10));
    break;
  case 0xf4:
    sqlite3Vacuum(param_5,0,*(undefined8 *)(lVar6 + 8));
    break;
  case 0xf5:
    sqlite3Vacuum(param_5,lVar6 + -0x10,*(undefined8 *)(lVar6 + 8));
    break;
  case 0xf8:
    sqlite3Pragma(param_5,lVar6 + -0x10,lVar6 + 8,0,0);
    break;
  case 0xf9:
    sqlite3Pragma(param_5,lVar6 + -0x40,lVar6 + -0x28,lVar6 + 8,0);
    break;
  case 0xfa:
    sqlite3Pragma(param_5,lVar6 + -0x58,lVar6 + -0x40,lVar6 + -0x10,0);
    break;
  case 0xfb:
    sqlite3Pragma(param_5,lVar6 + -0x40,lVar6 + -0x28,lVar6 + 8,1);
    break;
  case 0xfc:
    sqlite3Pragma(param_5,lVar6 + -0x58,lVar6 + -0x40,lVar6 + -0x10,1);
    break;
  case 0xff:
    local_78._8_4_ =
         ((int)*(undefined8 *)(lVar6 + 8) - (int)*(undefined8 *)(lVar6 + -0x40)) +
         *(int *)(lVar6 + 0x10);
    local_78._0_8_ = *(undefined8 *)(lVar6 + -0x40);
    sqlite3FinishTrigger(param_5,*(undefined8 *)(lVar6 + -0x10),local_78);
    break;
  case 0x100:
    sqlite3BeginTrigger(param_5,lVar6 + -0xa0,lVar6 + -0x88,*(undefined4 *)(lVar6 + -0x70),
                        *(undefined4 *)(lVar6 + -0x58),*(undefined8 *)(lVar6 + -0x50),
                        *(undefined8 *)(lVar6 + -0x28),*(undefined8 *)(lVar6 + 8),
                        *(undefined4 *)(lVar6 + -0xe8),*(undefined4 *)(lVar6 + -0xb8));
    if (*(int *)(lVar6 + -0x80) == 0) {
      *(undefined8 *)(lVar6 + -0xe8) = *(undefined8 *)(lVar6 + -0xa0);
      *(undefined8 *)(lVar6 + -0xe0) = *(undefined8 *)(lVar6 + -0x98);
    }
    else {
      *(undefined8 *)(lVar6 + -0xe8) = *(undefined8 *)(lVar6 + -0x88);
      *(undefined8 *)(lVar6 + -0xe0) = *(undefined8 *)(lVar6 + -0x80);
    }
    break;
  case 0x102:
    *(undefined4 *)(lVar6 + -0x10) = 0x41;
    break;
  case 0x103:
    *(undefined4 *)(lVar6 + 0x20) = 0x21;
    break;
  case 0x104:
  case 0x105:
    *(undefined8 *)(lVar6 + 0x10) = 0;
    *(uint *)(lVar6 + 8) = (uint)*(ushort *)(lVar6 + 2);
    break;
  case 0x106:
    *(undefined4 *)(lVar6 + -0x28) = 0x80;
    *(undefined8 *)(lVar6 + -0x20) = *(undefined8 *)(lVar6 + 8);
    break;
  case 0x107:
  case 0x11a:
    *(undefined8 *)(lVar6 + 0x20) = 0;
    break;
  case 0x109:
    lVar21 = *(long *)(lVar6 + -0x28);
    uVar19 = *(undefined8 *)(lVar6 + -0x10);
    *(undefined8 *)(*(long *)(lVar21 + 0x58) + 0x50) = uVar19;
    *(undefined8 *)(lVar21 + 0x58) = uVar19;
    break;
  case 0x10a:
    *(long *)(*(long *)(lVar6 + -0x10) + 0x58) = *(long *)(lVar6 + -0x10);
    break;
  case 0x10b:
    *(undefined8 *)(lVar6 + -0x28) = *(undefined8 *)(lVar6 + 8);
    *(undefined8 *)(lVar6 + -0x20) = *(undefined8 *)(lVar6 + 0x10);
    sqlite3ErrorMsg(param_5,
                    "qualified table names are not allowed on INSERT, UPDATE, and DELETE statements within triggers"
                   );
    break;
  case 0x10c:
    sqlite3ErrorMsg(param_5,
                    "the INDEXED BY clause is not allowed on UPDATE or DELETE statements within triggers"
                   );
    break;
  case 0x10d:
    sqlite3ErrorMsg(param_5,
                    "the NOT INDEXED clause is not allowed on UPDATE or DELETE statements within triggers"
                   );
    break;
  case 0x10e:
    lVar21 = *param_5;
    local_98 = *(undefined8 *)(lVar6 + -0x28);
    uVar10 = *(undefined4 *)(lVar6 + -0xa0);
    lVar20 = *(long *)(lVar6 + -0x10);
    lVar35 = *(long *)(lVar6 + -0x40);
    lVar25 = triggerStepAllocate(param_5,0x80,lVar6 + -0x88,*(undefined8 *)(lVar6 + -0xb8),
                                 *(undefined8 *)(lVar6 + 8));
    if (lVar25 == 0) {
LAB_004a31d0:
      if (lVar35 != 0) {
        exprListDeleteNN(lVar21,lVar35);
      }
      if (lVar20 != 0) {
        sqlite3ExprDeleteNN(lVar21,lVar20);
      }
    }
    else {
      uVar40 = (undefined1)uVar10;
      if (*(byte *)((long)param_5 + 0x10c) < 2) {
        uVar19 = sqlite3ExprListDup(lVar21,lVar35,1);
        *(undefined8 *)(lVar25 + 0x30) = uVar19;
        if (lVar20 == 0) {
          uVar19 = 0;
        }
        else {
          uVar19 = exprDup(lVar21,lVar20,1,0);
        }
        *(undefined8 *)(lVar25 + 0x28) = uVar19;
        uVar19 = sqlite3SrcListDup(lVar21,local_98,1);
        *(undefined8 *)(lVar25 + 0x20) = uVar19;
        *(undefined1 *)(lVar25 + 1) = uVar40;
        goto LAB_004a31d0;
      }
      *(long *)(lVar25 + 0x30) = lVar35;
      *(long *)(lVar25 + 0x28) = lVar20;
      *(undefined1 *)(lVar25 + 1) = uVar40;
      *(undefined8 *)(lVar25 + 0x20) = local_98;
      local_98 = 0;
    }
    sqlite3SrcListDelete(lVar21,local_98);
    *(long *)(lVar6 + -0xb8) = lVar25;
    break;
  case 0x10f:
    plVar11 = *(long **)(lVar6 + -0x10);
    lVar21 = *param_5;
    lVar20 = *(long *)(lVar6 + -0x28);
    lVar35 = *(long *)(lVar6 + -0x40);
    uVar10 = *(undefined4 *)(lVar6 + -0x88);
    lVar25 = triggerStepAllocate(param_5,0x7e,lVar6 + -0x58,*(undefined8 *)(lVar6 + -0xa0),
                                 *(undefined8 *)(lVar6 + 8));
    if (lVar25 == 0) {
      if (lVar35 != 0) {
        sqlite3IdListDelete_part_0(lVar21,lVar35);
      }
      if (plVar11 != (long *)0x0) {
        upsertDelete(lVar21,plVar11);
      }
LAB_004a35e0:
      if (lVar20 != 0) {
        clearSelect(lVar21,lVar20,1);
      }
    }
    else {
      uVar40 = (undefined1)uVar10;
      if (*(byte *)((long)param_5 + 0x10c) < 2) {
        uVar19 = sqlite3SelectDup(lVar21,lVar20,1);
        *(undefined8 *)(lVar25 + 0x10) = uVar19;
        *(long *)(lVar25 + 0x38) = lVar35;
        *(long **)(lVar25 + 0x40) = plVar11;
        *(undefined1 *)(lVar25 + 1) = uVar40;
        if ((plVar11 != (long *)0x0) && (*plVar11 != 0)) {
          sqlite3HasExplicitNulls_part_0(param_5);
        }
        goto LAB_004a35e0;
      }
      *(long *)(lVar25 + 0x10) = lVar20;
      *(long *)(lVar25 + 0x38) = lVar35;
      *(long **)(lVar25 + 0x40) = plVar11;
      *(undefined1 *)(lVar25 + 1) = uVar40;
      if ((plVar11 != (long *)0x0) && (*plVar11 != 0)) {
        sqlite3HasExplicitNulls_part_0(param_5);
      }
    }
    *(long *)(lVar6 + -0xa0) = lVar25;
    break;
  case 0x110:
    lVar21 = *param_5;
    lVar20 = *(long *)(lVar6 + -0x10);
    lVar35 = triggerStepAllocate(param_5,0x7f,lVar6 + -0x40,*(undefined8 *)(lVar6 + -0x70),
                                 *(undefined8 *)(lVar6 + 8));
    if (lVar35 == 0) {
      if (lVar20 != 0) {
LAB_004a3635:
        sqlite3ExprDeleteNN(lVar21,lVar20);
      }
    }
    else if (*(byte *)((long)param_5 + 0x10c) < 2) {
      if (lVar20 != 0) {
        uVar19 = exprDup(lVar21,lVar20,1,0);
        *(undefined8 *)(lVar35 + 0x28) = uVar19;
        *(undefined1 *)(lVar35 + 1) = 0xb;
        goto LAB_004a3635;
      }
      *(undefined1 *)(lVar35 + 1) = 0xb;
      *(undefined8 *)(lVar35 + 0x28) = 0;
    }
    else {
      *(long *)(lVar35 + 0x28) = lVar20;
      *(undefined1 *)(lVar35 + 1) = 0xb;
    }
    *(long *)(lVar6 + -0x70) = lVar35;
    break;
  case 0x111:
    lVar21 = *(long *)(lVar6 + -0x10);
    lVar20 = *param_5;
    uVar19 = *(undefined8 *)(lVar6 + 8);
    uVar26 = *(undefined8 *)(lVar6 + -0x28);
    puVar22 = (undefined2 *)sqlite3DbMallocZero(lVar20,0x60);
    if (puVar22 == (undefined2 *)0x0) {
      if (lVar21 != 0) {
        clearSelect(lVar20,lVar21,1);
      }
    }
    else {
      *(long *)(puVar22 + 8) = lVar21;
      *puVar22 = 0xb89;
      pbVar23 = (byte *)sqlite3DbSpanDup(lVar20,uVar26,uVar19);
      if ((pbVar23 != (byte *)0x0) && (bVar1 = *pbVar23, bVar1 != 0)) {
        pbVar34 = pbVar23;
        do {
          if ((sqlite3CtypeMap[bVar1] & 1) != 0) {
            *pbVar34 = 0x20;
          }
          bVar1 = pbVar34[1];
          pbVar34 = pbVar34 + 1;
        } while (bVar1 != 0);
      }
      *(byte **)(puVar22 + 0x24) = pbVar23;
    }
    *(undefined2 **)(lVar6 + -0x28) = puVar22;
    break;
  case 0x112:
    lVar21 = sqlite3PExpr(param_5,0x47,0,0);
    *(long *)(lVar6 + -0x40) = lVar21;
    if (lVar21 != 0) {
      *(undefined1 *)(lVar21 + 1) = 4;
    }
    break;
  case 0x113:
    lVar21 = sqlite3ExprAlloc(*param_5,0x47,lVar6 + -0x10,1);
    *(long *)(lVar6 + -0x70) = lVar21;
    if (lVar21 != 0) {
      *(char *)(lVar21 + 1) = (char)*(undefined4 *)(lVar6 + -0x40);
    }
    break;
  case 0x114:
    *(undefined4 *)(lVar6 + 8) = 1;
    break;
  case 0x116:
    *(undefined4 *)(lVar6 + 8) = 3;
    break;
  case 0x117:
    sqlite3DropTrigger(param_5,*(undefined8 *)(lVar6 + 8),*(undefined4 *)(lVar6 + -0x10));
    break;
  case 0x118:
    codeAttach(param_5,0x18,attach_func_31,*(undefined8 *)(lVar6 + -0x40),
               *(undefined8 *)(lVar6 + -0x40),*(undefined8 *)(lVar6 + -0x10),
               *(undefined8 *)(lVar6 + 8));
    break;
  case 0x119:
    codeAttach(param_5,0x19,detach_func_28,*(undefined8 *)(lVar6 + 8),0,0,*(undefined8 *)(lVar6 + 8)
              );
    break;
  case 0x11c:
    iVar9 = sqlite3ReadSchema(param_5);
    if (iVar9 == 0) {
      reindexDatabases(param_5,0);
    }
    break;
  case 0x11d:
    sqlite3Reindex(param_5,lVar6 + -0x10,lVar6 + 8);
    break;
  case 0x11e:
    sqlite3Analyze(param_5,0,0);
    break;
  case 0x11f:
    sqlite3Analyze(param_5,lVar6 + -0x10,lVar6 + 8);
    break;
  case 0x120:
    sqlite3AlterRenameTable(param_5,*(undefined8 *)(lVar6 + -0x40),lVar6 + 8);
    break;
  case 0x121:
    *(int *)(lVar6 + -8) =
         ((int)param_5[0x1f] - (int)*(undefined8 *)(lVar6 + -0x10)) + (int)param_5[0x20];
    sqlite3AlterFinishAddColumn(param_5,lVar6 + -0x10);
    break;
  case 0x122:
    sqlite3AlterDropColumn(param_5,*(undefined8 *)(lVar6 + -0x40),lVar6 + 8);
    break;
  case 0x123:
    lVar21 = *param_5;
    *(char *)((long)param_5 + 0x24) = *(char *)((long)param_5 + 0x24) + '\x01';
    uVar19 = *(undefined8 *)(lVar6 + 8);
    piVar28 = (int *)(lVar21 + 0x198);
    *piVar28 = *piVar28 + 1;
    *(undefined2 *)(lVar21 + 0x19c) = 0;
    sqlite3AlterBeginAddColumn(param_5,uVar19);
    break;
  case 0x124:
    sqlite3AlterRenameColumn(param_5,*(undefined8 *)(lVar6 + -0x70),lVar6 + -0x28,lVar6 + 8);
    break;
  case 0x125:
    sqlite3VtabFinishParse(param_5,0);
    break;
  case 0x126:
    sqlite3VtabFinishParse(param_5,lVar6 + 8);
    break;
  case 0x127:
    sqlite3StartTable(param_5,lVar6 + -0x40,lVar6 + -0x28,0,0,1,*(undefined4 *)(lVar6 + -0x58));
    puVar18 = (undefined8 *)param_5[0x27];
    if (puVar18 != (undefined8 *)0x0) {
      *(undefined1 *)((long)puVar18 + 0x3f) = 1;
      lVar21 = *param_5;
      uVar19 = sqlite3DbStrNDup(lVar21,*(undefined8 *)(lVar6 + 8),*(undefined4 *)(lVar6 + 0x10));
      sqlite3Dequote(uVar19);
      addModuleArgument(param_5,puVar18,uVar19);
      addModuleArgument(param_5,puVar18,0);
      uVar19 = sqlite3DbStrDup(lVar21,*puVar18);
      addModuleArgument(param_5,puVar18,uVar19);
      puVar16 = (undefined8 *)puVar18[9];
      *(int *)(param_5 + 0x1e) =
           (*(int *)(lVar6 + 0x10) + (int)*(undefined8 *)(lVar6 + 8)) - (int)param_5[0x1d];
      if (puVar16 != (undefined8 *)0x0) {
        lVar20 = puVar18[0xc];
        if (lVar20 == 0) {
          lVar35 = -0x100000;
        }
        else if (*(long *)(*(long *)(lVar21 + 0x20) + 0x18) == lVar20) {
          lVar35 = 0;
        }
        else {
          lVar25 = 0x20;
          do {
            lVar35 = lVar25;
            lVar25 = lVar35 + 0x20;
          } while (lVar20 != *(long *)(*(long *)(lVar21 + 0x20) + -8 + lVar35 + 0x20));
        }
        sqlite3AuthCheck(param_5,0x1d,*puVar18,*puVar16,
                         *(undefined8 *)(*(long *)(*param_5 + 0x20) + lVar35));
      }
    }
    break;
  case 0x128:
    if ((param_5[0x2b] != 0) && (param_5[0x27] != 0)) {
      uVar19 = sqlite3DbStrNDup(*param_5,param_5[0x2b],(long)(int)param_5[0x2c]);
      addModuleArgument(param_5,param_5[0x27],uVar19);
    }
    param_5[0x2b] = 0;
    *(undefined4 *)(param_5 + 0x2c) = 0;
    break;
  case 0x129:
  case 0x12a:
  case 299:
    if (param_5[0x2b] == 0) {
      lVar21 = *(long *)(lVar6 + 8);
      *(int *)(param_5 + 0x2c) = *(int *)(lVar6 + 0x10);
      param_5[0x2b] = lVar21;
    }
    else {
      *(int *)(param_5 + 0x2c) =
           (*(int *)(lVar6 + 0x10) + (int)*(undefined8 *)(lVar6 + 8)) - (int)param_5[0x2b];
    }
    break;
  case 300:
  case 0x12d:
    lVar21 = *(long *)(lVar6 + 8);
    if (lVar21 != 0) {
      if (*param_5 == 0) {
        plVar11 = (long *)sqlite3Malloc(0x18);
      }
      else {
        plVar11 = (long *)sqlite3DbMallocRawNN(*param_5,0x18);
      }
      if (plVar11 == (long *)0x0) {
        sqlite3WithDelete_part_0(*param_5,lVar21);
      }
      else {
        lVar20 = param_5[6];
        *plVar11 = param_5[0x30];
        param_5[0x30] = (long)plVar11;
        plVar11[1] = lVar21;
        plVar11[2] = (long)sqlite3WithDelete;
        if ((int)lVar20 == 0) {
          *(long *)(lVar21 + 8) = param_5[0x2f];
          param_5[0x2f] = lVar21;
        }
      }
    }
    break;
  case 0x12e:
    *(undefined1 *)(lVar6 + 8) = 1;
    break;
  case 0x12f:
    *(undefined1 *)(lVar6 + -0x10) = 0;
    break;
  case 0x130:
    *(undefined1 *)(lVar6 + -0x28) = 2;
    break;
  case 0x131:
    lVar21 = *(long *)(lVar6 + -0x58);
    lVar20 = *param_5;
    uVar40 = *(undefined1 *)(lVar6 + -0x40);
    lVar35 = *(long *)(lVar6 + -0x10);
    puVar18 = (undefined8 *)sqlite3DbMallocZero(lVar20,0x30);
    if (*(char *)(lVar20 + 99) == '\0') {
      uVar19 = *(undefined8 *)(lVar6 + -0x70);
      lVar20 = *param_5;
      puVar18[1] = lVar21;
      puVar18[2] = lVar35;
      uVar19 = sqlite3DbStrNDup(lVar20,uVar19,*(undefined4 *)(lVar6 + -0x68));
      sqlite3Dequote();
      *puVar18 = uVar19;
      *(undefined1 *)(puVar18 + 5) = uVar40;
    }
    else {
      if (lVar21 != 0) {
        exprListDeleteNN(lVar20,lVar21);
      }
      if (lVar35 != 0) {
        clearSelect(lVar20,lVar35,1);
      }
    }
    *(undefined8 **)(lVar6 + -0x70) = puVar18;
    break;
  case 0x132:
    uVar19 = sqlite3WithAdd(param_5,0,*(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + 8) = uVar19;
    break;
  case 0x133:
    uVar19 = sqlite3WithAdd(param_5,*(undefined8 *)(lVar6 + -0x28),*(undefined8 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x28) = uVar19;
    break;
  case 0x135:
    sqlite3WindowChain(param_5,*(undefined8 *)(lVar6 + 8),*(undefined8 *)(lVar6 + -0x28));
    lVar21 = *(long *)(lVar6 + 8);
    *(undefined8 *)(lVar21 + 0x40) = *(undefined8 *)(lVar6 + -0x28);
    *(long *)(lVar6 + -0x28) = lVar21;
    break;
  case 0x136:
    puVar18 = *(undefined8 **)(lVar6 + -0x10);
    uVar19 = 0;
    if (puVar18 != (undefined8 *)0x0) {
      uVar19 = sqlite3DbStrNDup(*param_5,*(undefined8 *)(lVar6 + -0x58),
                                *(undefined4 *)(lVar6 + -0x50));
      *puVar18 = uVar19;
      uVar19 = *(undefined8 *)(lVar6 + -0x10);
    }
    *(undefined8 *)(lVar6 + -0x58) = uVar19;
    break;
  case 0x137:
    lVar21 = *(long *)(lVar6 + 8);
    lVar20 = *(long *)(lVar6 + -0x10);
    if (lVar21 == 0) {
      if (*(long *)(lVar6 + -0x28) != 0) {
        exprListDeleteNN(*param_5);
      }
      if (lVar20 != 0) {
        exprListDeleteNN(*param_5,lVar20);
      }
    }
    else {
      *(long *)(lVar21 + 0x10) = *(long *)(lVar6 + -0x28);
      *(long *)(lVar21 + 0x18) = lVar20;
    }
    *(long *)(lVar6 + -0x58) = lVar21;
    break;
  case 0x138:
    uVar19 = sqlite3WindowAssemble
                       (param_5,*(undefined8 *)(lVar6 + 8),*(undefined8 *)(lVar6 + -0x28),
                        *(undefined8 *)(lVar6 + -0x10),lVar6 + -0x70);
    *(undefined8 *)(lVar6 + -0x70) = uVar19;
    break;
  case 0x139:
    lVar21 = *(long *)(lVar6 + 8);
    lVar20 = *(long *)(lVar6 + -0x10);
    if (lVar21 == 0) {
      if (lVar20 != 0) {
        exprListDeleteNN(*param_5);
      }
    }
    else {
      *(undefined8 *)(lVar21 + 0x10) = 0;
      *(long *)(lVar21 + 0x18) = lVar20;
    }
    *(long *)(lVar6 + -0x40) = lVar21;
    break;
  case 0x13a:
    lVar21 = *(long *)(lVar6 + 8);
    lVar20 = *param_5;
    if (lVar21 == 0) {
      if (*(long *)(lVar6 + -0x10) != 0) {
        exprListDeleteNN(lVar20);
      }
    }
    else {
      *(long *)(lVar21 + 0x18) = *(long *)(lVar6 + -0x10);
      uVar10 = *(undefined4 *)(lVar6 + -0x50);
      *(undefined8 *)(lVar21 + 0x10) = 0;
      uVar19 = sqlite3DbStrNDup(lVar20,*(undefined8 *)(lVar6 + -0x58),uVar10);
      *(undefined8 *)(lVar21 + 8) = uVar19;
    }
    *(long *)(lVar6 + -0x58) = lVar21;
    break;
  case 0x13c:
    lVar21 = *(long *)(lVar6 + 8);
    if (lVar21 != 0) {
      uVar10 = *(undefined4 *)(lVar6 + -8);
      uVar19 = *(undefined8 *)(lVar6 + -0x10);
      lVar20 = *param_5;
      *(undefined1 (*) [16])(lVar21 + 0x10) = (undefined1  [16])0x0;
      uVar19 = sqlite3DbStrNDup(lVar20,uVar19,uVar10);
      *(undefined8 *)(lVar21 + 8) = uVar19;
    }
    *(long *)(lVar6 + -0x10) = lVar21;
    break;
  case 0x13d:
    uVar19 = sqlite3WindowAlloc(param_5,0,0x5a,0,0x55,0,0);
    *(undefined8 *)(lVar6 + 0x20) = uVar19;
    break;
  case 0x13e:
    uVar19 = sqlite3WindowAlloc(param_5,*(undefined4 *)(lVar6 + -0x28),
                                *(undefined4 *)(lVar6 + -0x10),*(undefined8 *)(lVar6 + -8),0x55,0,
                                *(undefined1 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x28) = uVar19;
    break;
  case 0x13f:
    uVar19 = sqlite3WindowAlloc(param_5,*(undefined4 *)(lVar6 + -0x70),
                                *(undefined4 *)(lVar6 + -0x40),*(undefined8 *)(lVar6 + -0x38),
                                *(undefined4 *)(lVar6 + -0x10),*(undefined8 *)(lVar6 + -8),
                                *(undefined1 *)(lVar6 + 8));
    *(undefined8 *)(lVar6 + -0x70) = uVar19;
    break;
  case 0x142:
  case 0x144:
  case 0x146:
    *(undefined8 *)(lVar6 + -8) = 0;
    *(uint *)(lVar6 + -0x10) = (uint)*(ushort *)(lVar6 + -0x16);
    break;
  case 0x145:
    *(undefined8 *)(lVar6 + -8) = *(undefined8 *)(lVar6 + -0x10);
    *(uint *)(lVar6 + -0x10) = (uint)*(ushort *)(lVar6 + 2);
    break;
  case 0x147:
    *(undefined1 *)(lVar6 + 0x20) = 0;
    break;
  case 0x148:
    *(undefined1 *)(lVar6 + -0x10) = *(undefined1 *)(lVar6 + 8);
    break;
  case 0x149:
  case 0x14a:
    *(char *)(lVar6 + -0x10) = (char)*(undefined2 *)(lVar6 + -0x16);
    break;
  case 0x14b:
    *(char *)(lVar6 + 8) = (char)*(undefined2 *)(lVar6 + 2);
    break;
  case 0x14c:
    *(undefined8 *)(lVar6 + -0x10) = *(undefined8 *)(lVar6 + 8);
    break;
  case 0x14d:
    lVar21 = *(long *)(lVar6 + 8);
    if (lVar21 == 0) {
      if (*(long *)(lVar6 + -0x10) != 0) {
        sqlite3ExprDeleteNN(*param_5);
        lVar21 = *(long *)(lVar6 + 8);
      }
    }
    else {
      *(long *)(lVar21 + 0x48) = *(long *)(lVar6 + -0x10);
    }
    *(long *)(lVar6 + -0x10) = lVar21;
    break;
  case 0x14f:
    lVar20 = sqlite3DbMallocZero(*param_5,0x90);
    lVar21 = *(long *)(lVar6 + 8);
    if (lVar20 == 0) {
      if (lVar21 != 0) {
        sqlite3ExprDeleteNN(*param_5);
      }
    }
    else {
      *(undefined1 *)(lVar20 + 0x20) = 0xa5;
      *(long *)(lVar20 + 0x48) = lVar21;
    }
    *(long *)(lVar6 + 8) = lVar20;
    break;
  case 0x150:
    *(undefined8 *)(lVar6 + -0x40) = *(undefined8 *)(lVar6 + -0x10);
    break;
  case 0x151:
    puVar18 = (undefined8 *)sqlite3DbMallocZero(*param_5,0x90);
    *(undefined8 **)(lVar6 + -0x10) = puVar18;
    if (puVar18 != (undefined8 *)0x0) {
      uVar19 = sqlite3DbStrNDup(*param_5,*(undefined8 *)(lVar6 + 8),*(undefined4 *)(lVar6 + 0x10));
      *puVar18 = uVar19;
    }
    break;
  case 0x152:
    *(undefined8 *)(lVar6 + -0x58) = *(undefined8 *)(lVar6 + -0x10);
  }
  uVar2 = *(ushort *)(yyRuleInfoLhs + (ulong)param_2 * 2);
  uVar3 = *(undefined2 *)
           (yy_action +
           (long)(int)((int)*(short *)(yy_reduce_ofst +
                                      (ulong)*(ushort *)
                                              (lVar6 + (long)(char)yyRuleInfoNRhs[param_2] * 0x18) *
                                      2) + (uint)uVar2) * 2);
  puVar39 = (undefined4 *)(lVar6 + 0x18 + (long)(char)yyRuleInfoNRhs[param_2] * 0x18);
  *param_1 = (long)puVar39;
  *puVar39 = CONCAT22(uVar2,uVar3);
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3;
}

